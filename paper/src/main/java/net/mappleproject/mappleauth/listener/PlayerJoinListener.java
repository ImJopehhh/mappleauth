package net.mappleproject.mappleauth.listener;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;
import net.mappleproject.mappleauth.dialog.TosDialogPolicy;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.protocol.LoginSession;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PaperAuthWelcomeUI;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.*;

import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

public class PlayerJoinListener implements Listener {

    private final MappleAuth plugin;
    private final MiniMessage miniMessage = MiniMessage.miniMessage();

    public PlayerJoinListener(MappleAuth plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        if (plugin.isDatabaseLockdown()) {
            event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                    miniMessage.deserialize(plugin.getServiceUnavailableMessage()));
            return;
        }
        if (plugin.isProxyBridgeMode() || plugin.isProxyGuardOnlyMode()) {
            return;
        }

        UUID uuid = event.getUniqueId();
        String name = event.getName();
        String ip = event.getAddress() != null ? event.getAddress().getHostAddress() : null;
        if (plugin.getPreJoinAuthTicketStore() != null) {
            plugin.getPreJoinAuthTicketStore().invalidate(uuid);
        }
        boolean isOfficialV4 = uuid.version() == 4;
        if (!isOfficialV4 && plugin.getLimboManager() != null) {
            long pwLockSec = plugin.getLimboManager().getRemainingLockoutSeconds(name);
            if (pwLockSec > 0L) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                + "<red>Too many incorrect password attempts.</red><newline>"
                                + "<gray>Locked for <yellow>" + DurationParser.formatDuration(pwLockSec) + "</yellow>. Please try again later.</gray>"));
                return;
            }
        }
        if (!isOfficialV4 && plugin.getResetCodeGuard() != null) {
            long resetLockSec = plugin.getResetCodeGuard().getRemainingLockoutSeconds(name);
            if (resetLockSec > 0L) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                + "<red>Too many invalid password reset code attempts.</red><newline>"
                                + "<gray>Locked for <yellow>" + DurationParser.formatDuration(resetLockSec) + "</yellow>. Please try again later.</gray>"));
                return;
            }
        }
        boolean sjbEnabled = plugin.getBedrockSyncService() != null;

        // 1. Guard against duplicate online connections under the same username
        Player existing = plugin.getServer().getPlayerExact(name);
        if (existing != null && existing.isOnline()) {
            if (sjbEnabled
                    && !existing.getUniqueId().equals(uuid)
                    && plugin.getBedrockSyncService().wasRecentlyReclaimed(existing.getUniqueId())) {
                plugin.getLogger().info("[SJB Guard] Allowing Official owner " + name + " (" + uuid + ") while reclaimed Bedrock session drains.");
                return;
            }
            boolean isExistingBedrock = sjbEnabled &&
                    (plugin.getBedrockSyncService().isActiveLinkedBedrock(existing.getUniqueId()) || plugin.getFloodgateService().isBedrockPlayer(existing.getUniqueId()));
            boolean isIncomingBedrock = sjbEnabled && plugin.getBedrockSyncService().hasPendingSession(uuid);

            if (isExistingBedrock && !isIncomingBedrock) {
                if (plugin.getActivityLogService() != null) {
                    plugin.getActivityLogService().markSkipQuitLogout(existing.getUniqueId());
                    plugin.getActivityLogService().log(
                            ActivityEventType.SJB_SESSION_TAKEOVER,
                            existing.getUniqueId(),
                            existing.getName(),
                            null,
                            null,
                            getPlayerIp(existing),
                            "Java took over Bedrock"
                    );
                }
                SchedulerUtil.runEntity(plugin, existing, () -> {
                    existing.kick(miniMessage.deserialize(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                            "<gray>You were disconnected because your account logged in from another location.</gray>"
                    ));
                });
                plugin.getBedrockSyncService().removeActiveLinkedBedrock(existing.getUniqueId(), name);
                plugin.getLogger().info("[SJB Guard] Java player " + name + " initiated session takeover. Disconnecting in-game Bedrock player.");
            } else if (!isIncomingBedrock) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<red>An account with this username is already connected to the server.</red>"));
                plugin.getLogger().warning("[SJB Guard] Disallowed duplicate pre-login for username " + name + " (UUID: " + uuid + ")");
                return;
            }
        }

        if (!sjbEnabled) {
            return;
        }

        // 2. Guard against Java pre-login while Bedrock login is currently in progress
        if (plugin.getBedrockSyncService().isBedrockLoginInProgress(name)) {
            if (!plugin.getBedrockSyncService().hasPendingSession(uuid)) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<yellow>Your account is currently logging in from Bedrock Edition.</yellow><newline>" +
                                "<gray>Please wait a few moments for the Bedrock session to finish connecting.</gray>"));
                plugin.getLogger().warning("[SJB Guard] Disallowed Java pre-login for " + name + ": Bedrock handshake in progress.");
                return;
            }
        }

        // CHECKPOINT 2: Verifikasi pengawalan identitas Java pada saat Pre-Login
        if (plugin.getBedrockSyncService().hasPendingSession(uuid)) {
            boolean valid = plugin.getBedrockSyncService().validatePendingHandshake(uuid, name);
            if (!valid) {
                plugin.getBedrockSyncService().cancelPendingHandshake(uuid);
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<red>Fatal Security Error: Linked identity verification failed during pre-login!</red>"));
                plugin.getLogger().severe("[SJB Guard] Blocked pre-login for " + name + " (" + uuid + "): Linked identity mismatch!");
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onPlayerJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        String username = player.getName();

        if (plugin.isDatabaseLockdown()) {
            SchedulerUtil.runEntity(plugin, player, () ->
                    player.kick(miniMessage.deserialize(plugin.getServiceUnavailableMessage())));
            return;
        }

        if (plugin.isProxyGuardOnlyMode()) {
            plugin.notifyAdminIfUpdateAvailable(player);
            return;
        }

        if (plugin.isProxyBridgeMode()) {
            String ip = getPlayerIp(player);
            if (plugin.getPreJoinAuthTicketStore() != null) {
                Optional<AuthAction> preJoinAuth = plugin.getPreJoinAuthTicketStore().consume(uuid, ip);
                if (preJoinAuth.isPresent()) {
                    plugin.getBridgeListener().markPreJoinAuthenticated(uuid);
                    plugin.getBridgeListener().consumePendingStateIfPresent(player);
                    completePreJoinTicketWelcome(player, preJoinAuth.get() == AuthAction.REGISTER);
                    return;
                }
            }
            plugin.getLimboManager().beginBridgeHold(uuid);
            if (!plugin.getBridgeListener().consumePendingStateIfPresent(player)) {
                long timeoutSeconds = Math.max(1L, plugin.getConfig().getLong(
                        "proxy.auth-lobby.backend-handshake-timeout-seconds",
                        plugin.getConfig().getLong("proxy.bridge.backend-handshake-timeout-seconds", 5L)));
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (player.isOnline() && plugin.getBridgeListener() != null
                            && !plugin.getBridgeListener().isVerifiedConnection(uuid)) {
                        plugin.getLimboManager().cleanup(uuid);
                        player.kick(miniMessage.deserialize(plugin.getServiceUnavailableMessage()));
                    }
                }, timeoutSeconds * 20L);
            }
            return;
        }

        String ip = getPlayerIp(player);

        if (plugin.getProtocolListener() != null) {
            plugin.getProtocolListener().releaseLoginLock(ip, username);
        }

        InetSocketAddress address = player.getAddress();
        LoginSession session = (address != null && plugin.getProtocolListener() != null)
                ? plugin.getProtocolListener().getSession(address) : null;

        boolean floodgateEnabled = plugin.getFloodgateService().isFloodgateInstalled();
        boolean isFloodgatePlayer = floodgateEnabled && plugin.getFloodgateService().isBedrockPlayer(uuid);
        boolean isFloodgateId = floodgateEnabled && plugin.getFloodgateService().isFloodgateId(uuid);
        boolean hasPendingSjb = floodgateEnabled && plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().hasPendingSession(uuid);
        boolean isActualBedrock = net.mappleproject.mappleauth.floodgate.FloodgateService.isVerifiedBedrockIdentity(
                floodgateEnabled, isFloodgatePlayer, isFloodgateId
        ) || (hasPendingSjb && isFloodgatePlayer);

        // 0. CHECKPOINT 4: Guarded SJB Linked Bedrock Verification
        Optional<BedrockLink> optLink = plugin.getBedrockSyncService() != null ? plugin.getBedrockSyncService().getCachedLinkByJavaUuid(uuid) : Optional.empty();

        if (isActualBedrock && (hasPendingSjb || optLink.isPresent())) {
            if (optLink.isEmpty()) {
                if (plugin.getBedrockSyncService() != null) plugin.getBedrockSyncService().cancelPendingHandshake(uuid);
                player.kick(miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>Fatal Security Error: SJB Link data missing!</red>"));
                return;
            }
            BedrockLink link = optLink.get();

            // Guard 1: Must be recognized by Floodgate engine!
            if (!plugin.getFloodgateService().isBedrockPlayer(uuid)) {
                if (plugin.getBedrockSyncService() != null) plugin.getBedrockSyncService().cancelPendingHandshake(uuid);
                plugin.getLogger().severe("[SJB Guard] Fatal security violation: " + username + " (" + uuid + ") failed Floodgate engine verification!");
                player.kick(miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>FATAL SECURITY ERROR: Connection is not recognized by Floodgate engine!</red>"));
                return;
            }

            // Guard 2: UUID must match linked Java UUID!
            if (!uuid.equals(link.javaUuid())) {
                if (plugin.getBedrockSyncService() != null) plugin.getBedrockSyncService().cancelPendingHandshake(uuid);
                plugin.getLogger().severe("[SJB Guard] Fatal security violation: Player UUID " + uuid + " does not match linked Java UUID " + link.javaUuid() + "!");
                player.kick(miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>FATAL SECURITY ERROR: Player UUID does not match linked Java UUID!</red>"));
                return;
            }

            // Guard 3: Username prefix must be stripped and match linked Java username!
            if (!username.equalsIgnoreCase(link.javaUsername())) {
                if (plugin.getBedrockSyncService() != null) plugin.getBedrockSyncService().cancelPendingHandshake(uuid);
                plugin.getLogger().severe("[SJB Guard] Fatal security violation: Username '" + username + "' does not match linked Java username '" + link.javaUsername() + "'!");
                player.kick(miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>FATAL SECURITY ERROR: Username prefix stripping or identity mismatch!</red>"));
                return;
            }

            // Mark active linked bedrock
            plugin.getBedrockSyncService().markActiveLinkedBedrock(uuid, username);
            if (address != null && plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().removeSession(address);
            }

            handleLinkedBedrockJoin(player, ip, link);
            return;
        }

        // 1. BEDROCK (Floodgate) Player Detection (Standard unlinked)
        if (isActualBedrock) {
            if (address != null && plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().removeSession(address);
            }
            handleBedrockJoin(player, ip);
            return;
        }

        // 2. JAVA CLIENT: Clean up active linked bedrock flag if taking over from Bedrock
        if (plugin.getBedrockSyncService() != null) {
            plugin.getBedrockSyncService().removeActiveLinkedBedrock(uuid);
        }

        // JAVA OFFICIAL (Mojang Verified) Player Detection
        boolean isOfficialHandshake = (session != null && session.getAccountType() == AccountType.OFFICIAL);
        boolean isV4Uuid = (uuid.version() == 4);

        if (isOfficialHandshake || isV4Uuid) {
            if (address != null && plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().removeSession(address);
            }
            handleOfficialJoin(player, ip);
            return;
        }

        // 3. JAVA CRACKED Player Handling (check Pre-Join Configuration Dialog ticket first)
        if (plugin.getPreJoinAuthTicketStore() != null) {
            Optional<AuthAction> preJoinAuth = plugin.getPreJoinAuthTicketStore().consume(uuid, ip);
            if (preJoinAuth.isPresent()) {
                trackPostAuthAltJoin(player, ip);
                completePreJoinTicketWelcome(player, preJoinAuth.get() == AuthAction.REGISTER);
                if (address != null && plugin.getProtocolListener() != null) {
                    plugin.getProtocolListener().removeSession(address);
                }
                return;
            }
        }

        handleCrackedJoin(player, ip, session);
        if (address != null && plugin.getProtocolListener() != null) {
            plugin.getProtocolListener().removeSession(address);
        }
    }

    private void handleBedrockJoin(Player player, String ip) {
        trackPostAuthAltJoin(player, ip);
        String xuid = plugin.getFloodgateService().getBedrockXuid(player.getUniqueId());
        Timestamp now = new Timestamp(System.currentTimeMillis());

        AuthPlayer authPlayer = new AuthPlayer(
            player.getUniqueId(),
            player.getName(),
            AccountType.BEDROCK,
            null,
            false,
            xuid,
            null,
            now,
            now,
            ip
        );
        plugin.getAuthRepository().saveOrUpdate(authPlayer);
        if (plugin.getActivityLogService() != null) {
            plugin.getActivityLogService().log(
                    ActivityEventType.LOGIN,
                    player.getUniqueId(),
                    player.getName(),
                    null,
                    null,
                    ip,
                    "BEDROCK"
            );
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            AuthLimboManager.clearStaleLimboEffects(player);
            showBedrockWelcome(player);
            plugin.notifyAdminIfUpdateAvailable(player);
        });
    }

    private void handleOfficialJoin(Player player, String ip) {
        trackPostAuthAltJoin(player, ip);
        Timestamp now = new Timestamp(System.currentTimeMillis());
        AuthPlayer authPlayer = new AuthPlayer(
            player.getUniqueId(),
            player.getName(),
            AccountType.OFFICIAL,
            null,
            true, // isOfficialLocked
            null,
            null,
            now,
            now,
            ip
        );
        plugin.getAuthRepository().saveOrUpdate(authPlayer);
        if (plugin.getActivityLogService() != null) {
            plugin.getActivityLogService().log(
                    ActivityEventType.LOGIN,
                    player.getUniqueId(),
                    player.getName(),
                    null,
                    null,
                    ip,
                    "OFFICIAL"
            );
        }

        SchedulerUtil.runEntity(plugin, player, () -> {
            AuthLimboManager.clearStaleLimboEffects(player);
            showOfficialWelcome(player);
            plugin.notifyAdminIfUpdateAvailable(player);
        });
    }

    private void handleCrackedJoin(Player player, String ip, LoginSession session) {
        boolean isFlaggedCrackedUsingOfficial = session != null && session.isFlaggedCrackedUsingOfficial();

        // Cek status registrasi dan sesi auto-login (3 jam pada IP yang sama)
        plugin.getAuthRepository().findByUuid(player.getUniqueId()).thenAccept(optPlayer -> {
            boolean isRegistered = optPlayer.isPresent() && optPlayer.get().isRegistered();
            boolean tosAccepted = optPlayer.isPresent() && optPlayer.get().isTosAccepted();
            boolean hasActiveSession = optPlayer.isPresent() && optPlayer.get().isSessionActive(ip);
            boolean dialogEnabled = plugin.getConfig().getBoolean("settings.enable-tos-dialog", true);

            if (TosDialogPolicy.shouldWarnOfficialUsernameSpoof(isRegistered, tosAccepted, isFlaggedCrackedUsingOfficial)) {
                plugin.getLogger().warning(player.getName() + " detected as CRACK launcher using an OFFICIAL username!");
            }

            // Show ToS dialog strictly for unregistered accounts that have not accepted it yet
            if (TosDialogPolicy.shouldShowTos(isRegistered, tosAccepted, isFlaggedCrackedUsingOfficial, dialogEnabled)) {
                SchedulerUtil.runEntity(plugin, player, () -> {
                    plugin.getDialogRenderer().showTosWarningDialog(player);
                });
            }

            if (hasActiveSession) {
                trackPostAuthAltJoin(player, ip);
            } else {
                trackPreAuthAltLimbo(player, ip);
            }

            boolean hideInventory = plugin.getConfig().getBoolean("settings.cracked.hide-inventory", true);
            if (hasActiveSession && plugin.getActivityLogService() != null) {
                plugin.getActivityLogService().log(
                        ActivityEventType.LOGIN,
                        player.getUniqueId(),
                        player.getName(),
                        null,
                        null,
                        ip,
                        "CRACK Auto-Login"
                );
            }
            SchedulerUtil.runEntity(plugin, player, () -> {
                if (hasActiveSession) {
                    // Auto-login aktif!
                    AuthLimboManager.clearStaleLimboEffects(player);
                    showSessionRestoredWelcome(player);
                    plugin.notifyAdminIfUpdateAvailable(player);
                } else {
                    // Masukkan ke limbo (freeze + godmode + blind)
                    plugin.getLimboManager().putInLimbo(player, isRegistered, hideInventory);
                }
            });
        });
    }

    private void showBedrockWelcome(Player player) {
        PaperAuthWelcomeUI.showBedrockWelcome(player);
    }

    private void showOfficialWelcome(Player player) {
        PaperAuthWelcomeUI.showOfficialWelcome(player);
    }

    private void showSessionRestoredWelcome(Player player) {
        PaperAuthWelcomeUI.showCrackedAutoLoginWelcome(player);
    }

    private void completePreJoinTicketWelcome(Player player, boolean registeredNow) {
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            if (plugin.getLimboManager() != null) {
                plugin.getLimboManager().releaseFromLimbo(player);
            }
            AuthLimboManager.clearStaleLimboEffects(player);
            if (registeredNow) {
                PaperAuthWelcomeUI.showCrackedRegisterWelcome(player);
            } else {
                PaperAuthWelcomeUI.showCrackedLoginWelcome(player);
            }
            plugin.notifyAdminIfUpdateAvailable(player);
        });
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerMove(PlayerMoveEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            if (event.hasChangedBlock()) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerChat(AsyncChatEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
            PaperChatUI.sendError(event.getPlayer(), "Please complete the warning dialog before typing in chat!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerCommand(PlayerCommandPreprocessEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
            PaperChatUI.sendError(event.getPlayer(), "Please complete the warning dialog before using commands!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteractEntity(PlayerInteractEntityEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteractAtEntity(PlayerInteractAtEntityEvent event) {
        if (plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    private void handleLinkedBedrockJoin(Player player, String ip, BedrockLink link) {
        plugin.getLogger().info("[SJB Guard] Player " + player.getName() + " (" + player.getUniqueId() + ") successfully verified as linked Bedrock client!");

        plugin.getAuthRepository().findByUuid(link.javaUuid()).thenAccept(optJavaUser -> {
            boolean isOfficial = optJavaUser.isPresent() && optJavaUser.get().getAccountType() == AccountType.OFFICIAL;
            boolean isRegistered = optJavaUser.isPresent() && optJavaUser.get().isRegistered();
            boolean hasActiveSession = optJavaUser.isPresent() && optJavaUser.get().isSessionActive(ip);

            if (isOfficial || hasActiveSession) {
                trackPostAuthAltJoin(player, ip);
            } else {
                trackPreAuthAltLimbo(player, ip);
            }

            SchedulerUtil.runEntity(plugin, player, () -> {
                if (isOfficial) {
                    // Java account is Official: Bedrock player is authenticated via Xbox Live and linked by the owner
                    if (plugin.getActivityLogService() != null) {
                        plugin.getActivityLogService().log(
                                ActivityEventType.SJB_LOGIN,
                                player.getUniqueId(),
                                player.getName(),
                                null,
                                null,
                                ip,
                                "OFFICIAL"
                        );
                    }
                    AuthLimboManager.clearStaleLimboEffects(player);
                    showLinkedBedrockWelcome(player, link, true);
                    plugin.notifyAdminIfUpdateAvailable(player);
                } else if (hasActiveSession) {
                    // Cracked Java account with active session on this IP
                    if (plugin.getActivityLogService() != null) {
                        plugin.getActivityLogService().log(
                                ActivityEventType.SJB_LOGIN,
                                player.getUniqueId(),
                                player.getName(),
                                null,
                                null,
                                ip,
                                "CRACK Auto-Login"
                        );
                    }
                    AuthLimboManager.clearStaleLimboEffects(player);
                    showLinkedBedrockWelcome(player, link, false);
                    showSessionRestoredWelcome(player);
                    plugin.notifyAdminIfUpdateAvailable(player);
                } else {
                    // Cracked Java account without session: Must enter password of Java account
                    showLinkedBedrockWelcome(player, link, false);
                    plugin.getLimboManager().putInLimbo(player, isRegistered);
                }
            });
        });
    }

    private void showLinkedBedrockWelcome(Player player, BedrockLink link, boolean isOfficial) {
        PaperAuthWelcomeUI.showLinkedBedrockWelcome(
                player,
                link.bedrockName(),
                link.javaUsername()
        );
    }

    @EventHandler
    public void onPlayerQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        boolean wasSjb = plugin.getBedrockSyncService() != null
                && plugin.getBedrockSyncService().isActiveLinkedBedrock(uuid);
        if (!plugin.isProxyBridgeMode() && !plugin.isProxyGuardOnlyMode()
                && plugin.getActivityLogService() != null
                && !plugin.getActivityLogService().consumeSkipQuitLogout(uuid)) {
            plugin.getActivityLogService().log(
                    wasSjb ? ActivityEventType.SJB_LOGOUT : ActivityEventType.LOGOUT,
                    uuid,
                    player.getName(),
                    null,
                    null,
                    getPlayerIp(player),
                    "Disconnect"
            );
        }
        if (plugin.getAltDetectionService() != null) {
            plugin.getAltDetectionService().trackQuit(uuid);
        }
        if (plugin.getBridgeListener() != null) {
            plugin.getBridgeListener().cleanupPlayer(player.getUniqueId());
        }
        if (plugin.getDialogRenderer() != null) {
            plugin.getDialogRenderer().removePending(player.getUniqueId());
        }
        if (plugin.getPreJoinAuthTicketStore() != null) {
            plugin.getPreJoinAuthTicketStore().invalidate(player.getUniqueId());
        }
        if (plugin.getLimboManager() != null) {
            if (plugin.getLimboManager().isUnauthenticated(uuid)) {
                plugin.getLimboManager().releaseFromLimbo(player);
            } else {
                plugin.getLimboManager().cleanup(uuid);
            }
        }
        if (plugin.getBedrockSyncService() != null) {
            plugin.getBedrockSyncService().removeActiveLinkedBedrock(player.getUniqueId(), player.getName());
        }
        if (plugin.getProtocolListener() != null) {
            plugin.getProtocolListener().releaseLoginLock(getPlayerIp(player), player.getName());
            if (player.getAddress() != null) {
                plugin.getProtocolListener().removeSession(player.getAddress());
            }
        }
    }

    private void trackPostAuthAltJoin(Player player, String ip) {
        if (plugin.getAltDetectionService() != null) {
            plugin.getAltDetectionService().trackJoin(plugin.wrapPlayer(player), ip);
        }
    }

    private void trackPreAuthAltLimbo(Player player, String ip) {
        if (plugin.getAltDetectionService() != null) {
            plugin.getAltDetectionService().trackLimboPreAuth(plugin.wrapPlayer(player), ip);
        }
    }

    private String getPlayerIp(Player player) {
        InetSocketAddress address = player.getAddress();
        if (address != null && address.getAddress() != null) {
            return address.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}

package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConfigRpc;
import net.mappleproject.mappleauth.common.bridge.BridgeMessageType;
import net.mappleproject.mappleauth.common.platform.AuthSessionGateway;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.database.PasswordResetRepository;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.protocol.PreLoginRateLimiter;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.service.BedrockSyncService.ReclaimResult;
import net.mappleproject.mappleauth.service.ResetCodeGuard;
import net.mappleproject.mappleauth.service.UpdateCheckerService;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.AuthWelcomeTemplates;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PermissionNodes;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.mindrot.jbcrypt.BCrypt;

import java.sql.Timestamp;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.logging.Level;

/**
 * Coordinates PreLogin, Login, PostLogin, ServerConnect/Kick guards, failed attempt lockouts,
 * and signed Proxy <-> Paper bridge messaging identically on Velocity and BungeeCord.
 */
public class ProxySessionManager implements AuthSessionGateway {

    private static final int MAX_PENDING = 10_000;
    private static final long PENDING_TTL_MILLIS = 120_000L;
    private static final long LOGIN_LOCK_TTL_MILLIS = 5_000L;
    private static final String DEFAULT_THROTTLED_MESSAGE =
            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
            "<yellow>Connection throttled.</yellow><newline>" +
            "<gray>Please wait a few moments before reconnecting.</gray>";

    public enum PreLoginAction {
        ALLOW_ONLINE_MODE,
        ALLOW_OFFLINE_MODE,
        DENY
    }

    public record PreLoginDecision(
            PreLoginAction action,
            AccountType accountType,
            boolean flaggedOfficial,
            String denyReason
    ) {
        public static PreLoginDecision allowOnline() {
            return new PreLoginDecision(PreLoginAction.ALLOW_ONLINE_MODE, AccountType.OFFICIAL, false, null);
        }

        public static PreLoginDecision allowOffline(AccountType accountType, boolean flaggedOfficial) {
            return new PreLoginDecision(PreLoginAction.ALLOW_OFFLINE_MODE, accountType, flaggedOfficial, null);
        }

        public static PreLoginDecision deny(String reason) {
            return new PreLoginDecision(PreLoginAction.DENY, AccountType.CRACK, false, reason);
        }
    }

    public record LoginOutcome(boolean allowed, String denyReason, ProxyAuthSession session) {
        public static LoginOutcome allow(ProxyAuthSession session) {
            return new LoginOutcome(true, null, session);
        }

        public static LoginOutcome deny(String reason) {
            return new LoginOutcome(false, reason, null);
        }
    }

    private record PendingPreLogin(
            AccountType accountType,
            boolean flaggedOfficial,
            boolean bedrock,
            String bedrockXuid,
            String bedrockGamertag,
            long createdAtMillis
    ) {
        boolean isExpired(long now) {
            return (now - createdAtMillis) > PENDING_TTL_MILLIS;
        }
    }

    private static final class TransferGuardState {
        int attempts;
        long lastWarnAtMillis;
        String lastTarget = "";
    }

    private static final int MAX_UNAUTHORIZED_TRANSFERS = 5;
    private static final long TRANSFER_WARN_COOLDOWN_MS = 1_000L;

    private final PlatformAdapter plugin;
    private final AuthRepository authRepository;
    private final MojangService mojangService;
    private final FloodgateService floodgateService;
    private final BedrockSyncService bedrockSyncService;
    private final AltDetectionService altDetectionService;
    private final ProxyBridgeMessenger messenger;

    private final Map<String, PendingPreLogin> pendingPreLogins = new ConcurrentHashMap<>();
    private final Map<String, Long> activeLoginLocks = new ConcurrentHashMap<>();
    private final Map<UUID, ProxyAuthSession> sessions = new ConcurrentHashMap<>();
    private final Map<UUID, TransferGuardState> transferGuardStates = new ConcurrentHashMap<>();
    private final UsernameLockoutGuard passwordLockoutGuard = new UsernameLockoutGuard();

    private volatile PreLoginRateLimiter rateLimiter;
    private volatile List<String> authServers = List.of("auth", "lobby");
    private volatile List<String> allowedLimboCommands = List.of();
    private volatile String autoSendServer = "";
    private volatile boolean hideInventory = false;
    private volatile BridgeCodec bridgeCodec;
    private volatile boolean lockdownMode;
    private volatile ActivityLogService activityLogService;
    private volatile ResetCodeGuard resetCodeGuard;
    private volatile PasswordResetRepository passwordResetRepository;
    private volatile UpdateCheckerService updateChecker;
    private final CancellableTask cleanupTask;

    public ProxySessionManager(
            PlatformAdapter plugin,
            AuthRepository authRepository,
            MojangService mojangService,
            FloodgateService floodgateService,
            BedrockSyncService bedrockSyncService,
            AltDetectionService altDetectionService,
            BridgeCodec bridgeCodec,
            ProxyBridgeMessenger messenger,
            boolean lockdownMode
    ) {
        this.plugin = plugin;
        this.authRepository = authRepository;
        this.mojangService = mojangService;
        this.floodgateService = floodgateService;
        this.bedrockSyncService = bedrockSyncService;
        this.altDetectionService = altDetectionService;
        this.bridgeCodec = bridgeCodec;
        this.messenger = messenger;
        this.lockdownMode = lockdownMode;

        reload();

        this.cleanupTask = plugin.runAsyncTimer(() -> {
            long now = System.currentTimeMillis();
            pendingPreLogins.entrySet().removeIf(e -> e.getValue().isExpired(now));
            activeLoginLocks.entrySet().removeIf(e -> (now - e.getValue()) > LOGIN_LOCK_TTL_MILLIS);
            passwordLockoutGuard.pruneExpired();
            if (resetCodeGuard != null) {
                resetCodeGuard.pruneExpired();
            }
        }, 60L, 60L);
    }

    public void reload() {
        PluginConfig cfg = plugin.getConfig();
        boolean rateLimitEnabled = cfg.getBoolean("settings.security.rate-limit.enabled", true);
        if (rateLimitEnabled) {
            int maxPerIp = cfg.getInt("settings.security.rate-limit.max-per-ip-per-window", 8);
            long windowSeconds = cfg.getLong("settings.security.rate-limit.per-ip-window-seconds", 10L);
            int maxGlobal = cfg.getInt("settings.security.rate-limit.max-global-per-second", 120);
            this.rateLimiter = new PreLoginRateLimiter(maxPerIp, windowSeconds * 1000L, maxGlobal, 1000L);
        } else {
            this.rateLimiter = null;
        }
        List<String> configuredAuth = ProxyRoutingPolicy.normalizeServers(cfg.getStringList("proxy.routing.auth-servers"));
        this.authServers = configuredAuth.isEmpty() ? List.of("auth", "lobby") : configuredAuth;
        this.allowedLimboCommands = ProxyRoutingPolicy.normalizeCommands(cfg.getStringList("settings.cracked.allowed-commands"));
        this.autoSendServer = cfg.getString("proxy.routing.auto-send-server", "").trim();
        this.hideInventory = cfg.getBoolean("settings.cracked.hide-inventory", false);
    }

    public void updateBridgeCodec(BridgeCodec bridgeCodec) {
        this.bridgeCodec = bridgeCodec;
    }

    public void setLockdownMode(boolean lockdownMode) {
        this.lockdownMode = lockdownMode;
    }

    public void setActivityLogService(ActivityLogService activityLogService) {
        this.activityLogService = activityLogService;
    }

    public void setResetCodeGuard(ResetCodeGuard resetCodeGuard) {
        this.resetCodeGuard = resetCodeGuard;
    }

    public void setPasswordResetRepository(PasswordResetRepository passwordResetRepository) {
        this.passwordResetRepository = passwordResetRepository;
    }

    @Override
    public boolean isSjbSession(UUID uuid) {
        ProxyAuthSession session = uuid != null ? sessions.get(uuid) : null;
        return session != null && session.isSjbLinked();
    }

    public boolean isLockdownMode() {
        return lockdownMode;
    }

    public boolean isBridgeEnabled() {
        PluginConfig cfg = plugin.getConfig();
        boolean enabled = cfg.getBoolean("proxy.auth-lobby.enabled", cfg.getBoolean("proxy.bridge.enabled", true));
        return enabled && bridgeCodec != null;
    }

    public List<String> getAuthServers() {
        return authServers;
    }

    public String getAutoSendServer() {
        return autoSendServer;
    }

    public boolean isAllowedLimboCommand(String rawCommandOrInput) {
        return ProxyRoutingPolicy.isAllowedLimboCommand(rawCommandOrInput, allowedLimboCommands);
    }

    /**
     * Tracks unauthorized server switch attempts while unauthenticated, logs an anti-spam
     * console warning, and kicks the player from the network after 5 attempts.
     *
     * @return {@code true} if the player reached the limit and was kicked from the network.
     */
    public boolean recordUnauthorizedTransfer(PlatformPlayer player, String targetServer, String returnLobbyServer) {
        if (player == null) {
            return false;
        }
        UUID uuid = player.getUniqueId();
        String safeTarget = (targetServer != null && !targetServer.isBlank()) ? targetServer : "unknown";
        String safeLobby = (returnLobbyServer != null && !returnLobbyServer.isBlank()) ? returnLobbyServer : "lobby";

        TransferGuardState state = transferGuardStates.computeIfAbsent(uuid, k -> new TransferGuardState());
        int attempts;
        boolean shouldWarn;
        synchronized (state) {
            attempts = ++state.attempts;
            long now = System.currentTimeMillis();
            shouldWarn = attempts == 1
                    || attempts >= MAX_UNAUTHORIZED_TRANSFERS
                    || !safeTarget.equalsIgnoreCase(state.lastTarget)
                    || (now - state.lastWarnAtMillis) >= TRANSFER_WARN_COOLDOWN_MS;
            if (shouldWarn) {
                state.lastWarnAtMillis = now;
                state.lastTarget = safeTarget;
            }
        }

        if (attempts >= MAX_UNAUTHORIZED_TRANSFERS) {
            transferGuardStates.remove(uuid);
            if (activityLogService != null) {
                activityLogService.markSkipQuitLogout(uuid);
                activityLogService.log(
                        ActivityEventType.TRANSFER_GUARD_KICK,
                        uuid,
                        player.getName(),
                        null,
                        null,
                        player.getIp(),
                        "Target: " + safeTarget
                );
            }
            plugin.getLogger().warning("[Limbo Guard] Kicked unauthenticated player " + player.getName()
                    + " after " + attempts + " unauthorized server transfer attempts (last target: " + safeTarget + ").");
            player.kickMiniMessage(
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<red>Disconnected from the network due to repeated unauthorized server transfer attempts ("
                    + attempts + "/" + MAX_UNAUTHORIZED_TRANSFERS + ") before completing authentication.</red><newline>" +
                    "<gray>Please log in or register in the lobby before switching servers.</gray>"
            );
            return true;
        }

        if (shouldWarn) {
            plugin.getLogger().warning("[Limbo Guard] Pulled unauthenticated player " + player.getName()
                    + " back to '" + safeLobby + "' from '" + safeTarget
                    + "' (" + attempts + "/" + MAX_UNAUTHORIZED_TRANSFERS + ").");
        }
        return false;
    }

    public void shutdown() {
        CancellableTask.cancelQuietly(cleanupTask);
        for (ProxyAuthSession session : sessions.values()) {
            session.cancelTasks();
        }
        sessions.clear();
        pendingPreLogins.clear();
        activeLoginLocks.clear();
    }

    public Optional<ProxyAuthSession> getSession(UUID uuid) {
        return uuid != null ? Optional.ofNullable(sessions.get(uuid)) : Optional.empty();
    }

    @Override
    public boolean isUnauthenticated(UUID uuid) {
        if (lockdownMode || uuid == null) {
            return true;
        }
        ProxyAuthSession session = sessions.get(uuid);
        return session == null || !session.isAuthenticated();
    }

    @Override
    public boolean isUsernameLocked(String username) {
        return passwordLockoutGuard.isLocked(username);
    }

    @Override
    public long getRemainingLockoutSeconds(String username) {
        return passwordLockoutGuard.getRemainingLockoutSeconds(username);
    }

    @Override
    public UsernameLockoutGuard.FailureOutcome recordFailedAttempt(PlatformPlayer player, String ip) {
        UUID uuid = player.getUniqueId();
        int maxAttempts = plugin.getConfig().getInt(
                "settings.cracked.max-failed-attempts",
                UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS
        );
        UsernameLockoutGuard.FailureOutcome outcome = passwordLockoutGuard.recordFailure(player.getName(), maxAttempts);
        if (outcome.triggeredKick()) {
            String lockText = DurationParser.formatDuration(outcome.lockDurationSeconds());
            String reason = "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<red>Too many incorrect password attempts (" + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + ").</red><newline>" +
                    "<gray>Locked for <yellow>" + lockText + "</yellow>. Please try again later.</gray>";
            if (isBridgeEnabled()) {
                dispatchHandoffKick(uuid, reason);
            }
            messenger.disconnectPlayer(uuid, reason);
        }
        return outcome;
    }

    @Override
    public void clearFailedAttempts(String username) {
        passwordLockoutGuard.clearSuccess(username);
    }

    public void setUpdateChecker(UpdateCheckerService updateChecker) {
        this.updateChecker = updateChecker;
    }

    private void notifyAdminIfUpdateAvailable(PlatformPlayer player) {
        UpdateCheckerService checker = this.updateChecker;
        if (checker == null || player == null || !player.isOnline()) {
            return;
        }
        PluginConfig config = plugin.getConfig();
        if (!UpdateCheckerService.isEnabled(config) || !UpdateCheckerService.isNotifyAdminsEnabled(config)) {
            return;
        }
        if (!PermissionNodes.hasHierarchicalPermission(player::hasPermission, PermissionNodes.ADMIN_UPDATE_NOTIFY)) {
            return;
        }
        checker.getAvailableUpdate().ifPresent(result -> {
            if (checker.tryAcquireNotifyCooldown(player.getUniqueId())) {
                UpdateCheckerService.sendPlatformAdminNotification(player, result, checker.getNodeLabel());
            }
        });
    }

    @Override
    public void onAuthSuccess(PlatformPlayer player, String ip, boolean registration) {
        UUID uuid = player.getUniqueId();
        transferGuardStates.remove(uuid);
        ProxyAuthSession session = sessions.get(uuid);
        if (session != null) {
            session.setAuthenticated(true);
            session.setRegistered(true);
            session.resetFailedAttempts();
            session.cancelTasks();
        }
        if (altDetectionService != null) {
            altDetectionService.trackJoin(player, ip);
        }

        if (isBridgeEnabled()) {
            byte[] payload = bridgeCodec.encodeDetail(
                    BridgeMessageType.AUTH_UNLOCK,
                    uuid,
                    registration ? "REGISTER" : "LOGIN"
            );
            messenger.sendToCurrentBackend(uuid, payload);
            plugin.debug("Bridge", "Sent AUTH_UNLOCK for " + player.getName() + " (" + (registration ? "REGISTER" : "LOGIN") + ")");
        } else {
            boolean bedrock = session != null && (session.getAccountType() == AccountType.BEDROCK || session.isSjbLinked());
            AuthWelcomeTemplates.sendToPlatformPlayer(
                    player,
                    registration
                            ? AuthWelcomeTemplates.crackedRegister(player.getName(), bedrock)
                            : AuthWelcomeTemplates.crackedLogin(player.getName(), bedrock)
            );
        }
        plugin.debug("Auth", player.getName() + " authenticated via " + (registration ? "REGISTER" : "LOGIN")
                + " (bridge=" + isBridgeEnabled() + ", autoSend=" + autoSendServer + ")");
        notifyAdminIfUpdateAvailable(player);

        if (autoSendServer != null && !autoSendServer.isBlank()) {
            messenger.connectPlayer(uuid, autoSendServer);
        }
    }

    @Override
    public void onLogout(PlatformPlayer player) {
        UUID uuid = player.getUniqueId();
        transferGuardStates.remove(uuid);
        ProxyAuthSession session = sessions.remove(uuid);
        if (session != null) {
            session.cancelTasks();
        }
        String kickMsg = plugin.getConfig().getString("messages.logout-kick",
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<green>You have successfully logged out from the server.</green><newline>" +
                "<gray>Your auto-login session has been terminated.<newline>" +
                "<white>Please reconnect to log in again.</white>");
        if (isBridgeEnabled()) {
            dispatchHandoffKick(uuid, kickMsg);
        }
        messenger.disconnectPlayer(uuid, kickMsg);
    }

    @Override
    public void onPasswordChanged(PlatformPlayer player) {
        // Confirmation already dispatched by AuthService.
    }

    public void forceUnauthenticate(PlatformPlayer player) {
        UUID uuid = player.getUniqueId();
        ProxyAuthSession old = sessions.get(uuid);
        String ip = player.getIp();
        ProxyAuthSession updated = new ProxyAuthSession(
                uuid,
                player.getName(),
                ip,
                AccountType.CRACK,
                false,
                false,
                old != null && old.isFlaggedOfficial(),
                old != null && old.isSjbLinked(),
                old != null ? old.getLinkedJavaName() : null,
                old != null ? old.getBedrockGamertag() : null
        );
        if (old != null) {
            old.cancelTasks();
        }
        sessions.put(uuid, updated);
        scheduleLimboTimers(player, updated);
        sendAuthStateToBackend(updated);
        ChatUI.sendWarning(player, "Your account has been unregistered by an administrator.");
    }

    /**
     * Pure PreLogin evaluation shared by Velocity and BungeeCord adapters.
     */
    public static PreLoginDecision evaluateJavaPreLoginDecision(
            String username,
            UUID clientUuid,
            boolean lockedOfficial,
            MojangService.MojangLookupResult lookupResult,
            boolean allowCrackedOnOfficial,
            String officialSpoofMsg,
            String throttledMsg
    ) {
        String safeUser = username != null ? username : "";
        String renderedSpoof = officialSpoofMsg.replace("{player}", safeUser);

        if (lockedOfficial) {
            if (clientUuid != null && clientUuid.version() != 4) {
                return PreLoginDecision.deny(renderedSpoof);
            }
            return PreLoginDecision.allowOnline();
        }

        return switch (lookupResult.status()) {
            case OFFICIAL -> {
                UUID mojangUuid = lookupResult.uuid();
                boolean isClientClaimingOnline = clientUuid != null
                        && ((mojangUuid != null && clientUuid.equals(mojangUuid)) || clientUuid.version() == 4);
                if (isClientClaimingOnline) {
                    yield PreLoginDecision.allowOnline();
                } else if (allowCrackedOnOfficial) {
                    yield PreLoginDecision.allowOffline(AccountType.CRACK, true);
                } else {
                    yield PreLoginDecision.deny(renderedSpoof);
                }
            }
            case UNAVAILABLE -> {
                boolean isClientClaimingOnline = clientUuid != null && clientUuid.version() == 4;
                if (isClientClaimingOnline) {
                    yield PreLoginDecision.allowOnline();
                } else if (allowCrackedOnOfficial) {
                    yield PreLoginDecision.allowOffline(AccountType.CRACK, false);
                } else {
                    yield PreLoginDecision.deny(throttledMsg);
                }
            }
            case NOT_FOUND -> PreLoginDecision.allowOffline(AccountType.CRACK, false);
        };
    }

    public CompletableFuture<PreLoginDecision> resolvePreLogin(
            String username,
            UUID clientUuid,
            String ip,
            boolean isFloodgateApi,
            String bedrockXuid,
            String bedrockGamertag
    ) {
        if (lockdownMode) {
            plugin.debug("PreLogin", "Denied " + username + " (" + ip + "): lockdown active");
            return CompletableFuture.completedFuture(PreLoginDecision.deny(getServiceUnavailableMessage()));
        }

        boolean isExempt = altDetectionService != null && altDetectionService.isExemptCached(clientUuid, username, ip);
        if (!isExempt && rateLimiter != null && !rateLimiter.allow(ip)) {
            plugin.debug("PreLogin", "Denied " + username + " (" + ip + "): rate limited");
            return CompletableFuture.completedFuture(PreLoginDecision.deny(getThrottledMessage()));
        }

        boolean floodgateEnabled = floodgateService.isFloodgateInstalled();
        boolean isBedrockPrefix = floodgateService.isBedrockUsername(username);
        boolean isPendingSjb = bedrockSyncService != null && (
                (clientUuid != null && bedrockSyncService.hasPendingSession(clientUuid))
                        || bedrockSyncService.isPendingBedrockLogin(clientUuid, username)
        );
        boolean isBedrock = isFloodgateApi || (floodgateEnabled && (isBedrockPrefix || isPendingSjb));

        String lockKey = buildLockKey(ip, username);
        if (isBedrock) {
            putPendingPreLogin(lockKey, new PendingPreLogin(AccountType.BEDROCK, false, true, bedrockXuid, bedrockGamertag, System.currentTimeMillis()));
            PreLoginDecision decision = PreLoginDecision.allowOffline(AccountType.BEDROCK, false);
            plugin.debug("PreLogin", username + " (" + ip + ") -> " + decision.action() + " (type=" + decision.accountType() + ", bedrock=true)");
            return CompletableFuture.completedFuture(decision);
        }

        if (bedrockSyncService != null && bedrockSyncService.isBedrockLoginInProgress(username)) {
            plugin.debug("PreLogin", "Denied " + username + " (" + ip + "): SJB Bedrock login in progress");
            return CompletableFuture.completedFuture(PreLoginDecision.deny(
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>Your account is currently logging in from Bedrock Edition.</yellow><newline>" +
                    "<gray>Please wait a few moments for the Bedrock session to finish connecting.</gray>"
            ));
        }

        Optional<PlatformPlayer> existingOnline = plugin.getPlayer(username);
        if (existingOnline.isPresent() && existingOnline.get().isOnline()) {
            UUID existingUuid = existingOnline.get().getUniqueId();
            boolean existingBedrock = bedrockSyncService != null
                    && (bedrockSyncService.isActiveLinkedBedrock(existingUuid) || floodgateService.isBedrockPlayer(existingUuid));
            if (!existingBedrock) {
                plugin.debug("PreLogin", "Denied " + username + " (" + ip + "): already online");
                return CompletableFuture.completedFuture(PreLoginDecision.deny(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>An account with this username is already connected to the server.</red>"
                ));
            }
        }

        long now = System.currentTimeMillis();
        if (!tryAcquireLoginLock(lockKey, now)) {
            plugin.debug("PreLogin", "Denied " + username + " (" + ip + "): concurrent login lock");
            return CompletableFuture.completedFuture(PreLoginDecision.deny(
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>A login attempt for this account is already in progress.</yellow><newline>" +
                    "<gray>Please wait a few seconds before trying again.</gray>"
            ));
        }

        return authRepository.findByUsername(username).thenComposeAsync(optDb -> {
            boolean lockedOfficial = optDb.isPresent()
                    && (optDb.get().isOfficialLocked() || optDb.get().getAccountType() == AccountType.OFFICIAL);
            String spoofMsg = getOfficialSpoofKickMessage();
            String throttledMsg = getThrottledMessage();
            boolean allowCracked = plugin.getConfig().getBoolean("settings.allow-cracked-on-official-name",
                    plugin.getConfig().getBoolean("settings.allow-cracked-on-premium-name", true));

            if (lockedOfficial) {
                PreLoginDecision decision = evaluateJavaPreLoginDecision(
                        username, clientUuid, true, MojangService.MojangLookupResult.unavailable(),
                        allowCracked, spoofMsg, throttledMsg
                );
                if (decision.action() == PreLoginAction.DENY && activityLogService != null) {
                    activityLogService.log(
                            ActivityEventType.OFFICIAL_SPOOF_BLOCKED,
                            clientUuid,
                            username,
                            null,
                            null,
                            ip,
                            "Locked Official blocked cracked client"
                    );
                }
                finalizePreLoginDecision(lockKey, username, ip, decision);
                return CompletableFuture.completedFuture(decision);
            }

            return mojangService.lookupOfficialProfile(username).thenApply(lookupResult -> {
                PreLoginDecision decision = evaluateJavaPreLoginDecision(
                        username, clientUuid, false, lookupResult,
                        allowCracked, spoofMsg, throttledMsg
                );
                if (decision.action() == PreLoginAction.DENY
                        && lookupResult.status() == MojangService.LookupStatus.OFFICIAL
                        && activityLogService != null) {
                    activityLogService.log(
                            ActivityEventType.OFFICIAL_SPOOF_BLOCKED,
                            clientUuid,
                            username,
                            null,
                            null,
                            ip,
                            "Strict anti-spoof blocked cracked client"
                    );
                }
                finalizePreLoginDecision(lockKey, username, ip, decision);
                return decision;
            });
        }, PluginExecutors.safeDbExecutor(plugin)).exceptionally(ex -> {
            releaseLoginLock(lockKey);
            plugin.getLogger().log(Level.SEVERE, "Error during proxy PreLogin for " + username, ex);
            return PreLoginDecision.deny(getThrottledMessage());
        });
    }

    private void finalizePreLoginDecision(String lockKey, String username, String ip, PreLoginDecision decision) {
        plugin.debug("PreLogin", username + " (" + ip + ") -> " + decision.action()
                + " (type=" + decision.accountType() + ", flaggedOfficial=" + decision.flaggedOfficial() + ")");
        if (decision.action() == PreLoginAction.DENY) {
            releaseLoginLock(lockKey);
            return;
        }
        putPendingPreLogin(lockKey, new PendingPreLogin(
                decision.accountType(),
                decision.flaggedOfficial(),
                false,
                null,
                null,
                System.currentTimeMillis()
        ));
    }

    /**
     * Runs on LoginEvent (Velocity/Bungee) after encryption/UUID assignment and before PostLogin/ServerConnect.
     */
    public CompletableFuture<LoginOutcome> prepareSessionOnLogin(
            UUID uuid,
            String username,
            String ip,
            boolean onlineMode,
            boolean isFloodgatePlayer,
            boolean isFloodgateId
    ) {
        if (lockdownMode) {
            return CompletableFuture.completedFuture(LoginOutcome.deny(getServiceUnavailableMessage()));
        }
        boolean isOfficialVerified = !isFloodgatePlayer && !isFloodgateId && (onlineMode || uuid.version() == 4);
        if (!isOfficialVerified) {
            long pwLockSec = passwordLockoutGuard.getRemainingLockoutSeconds(username);
            if (pwLockSec > 0L) {
                return CompletableFuture.completedFuture(LoginOutcome.deny(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                + "<red>Too many incorrect password attempts.</red><newline>"
                                + "<gray>Locked for <yellow>" + DurationParser.formatDuration(pwLockSec) + "</yellow>. Please reconnect later.</gray>"
                ));
            }
            if (resetCodeGuard != null) {
                long resetLockSec = resetCodeGuard.getRemainingLockoutSeconds(username);
                if (resetLockSec > 0L) {
                    return CompletableFuture.completedFuture(LoginOutcome.deny(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                    + "<red>Too many invalid password reset code attempts.</red><newline>"
                                    + "<gray>Locked for <yellow>" + DurationParser.formatDuration(resetLockSec) + "</yellow>. Please reconnect later.</gray>"
                    ));
                }
            }
        }

        String lockKey = buildLockKey(ip, username);
        releaseLoginLock(lockKey);
        PendingPreLogin pending = pendingPreLogins.remove(lockKey);

        boolean floodgateEnabled = floodgateService.isFloodgateInstalled();
        boolean hasPendingSjb = floodgateEnabled && bedrockSyncService != null && bedrockSyncService.hasPendingSession(uuid);
        boolean isActualBedrock = FloodgateService.isVerifiedBedrockIdentity(floodgateEnabled, isFloodgatePlayer, isFloodgateId)
                || (hasPendingSjb && isFloodgatePlayer);

        boolean verifiedOfficial = !isActualBedrock && onlineMode;
        if (verifiedOfficial && bedrockSyncService != null) {
            return bedrockSyncService.reclaimOfficialUsername(uuid, username).thenCompose(reclaim -> {
                Set<UUID> reclaimedKickedUuids = kickRevokedSjbSessions(reclaim, username, uuid);
                return finishPrepareSessionOnLogin(
                        uuid, username, ip, onlineMode, isFloodgatePlayer, isFloodgateId,
                        pending, isActualBedrock, hasPendingSjb, reclaimedKickedUuids
                );
            });
        }

        return finishPrepareSessionOnLogin(
                uuid, username, ip, onlineMode, isFloodgatePlayer, isFloodgateId,
                pending, isActualBedrock, hasPendingSjb, Set.of()
        );
    }

    private Set<UUID> kickRevokedSjbSessions(ReclaimResult reclaim, String officialUsername, UUID officialUuid) {
        Set<UUID> kickedUuids = new HashSet<>();
        if (reclaim == null) {
            return kickedUuids;
        }
        String kickMessage = BedrockSyncService.buildOfficialClaimKickMiniMessage(officialUsername);
        for (BedrockLink revoked : reclaim.revokedLinks()) {
            plugin.getLogger().warning("[SJB Guard] Auto-unlinked stale SJB link (" + revoked.bedrockName()
                    + " -> " + revoked.javaUsername() + ", UUID " + revoked.javaUuid()
                    + ") because Official owner (" + officialUuid + ") claimed this username.");
            if (activityLogService != null) {
                activityLogService.markSkipQuitLogout(revoked.javaUuid());
                activityLogService.log(
                        ActivityEventType.SJB_AUTO_UNSYNC,
                        revoked.javaUuid(),
                        revoked.javaUsername(),
                        null,
                        null,
                        null,
                        "Claimed by Official"
                );
            }
            plugin.getPlayer(revoked.javaUuid()).ifPresent(online -> {
                if (online.isOnline() && kickedUuids.add(online.getUniqueId())) {
                    online.kickMiniMessage(kickMessage);
                }
            });
        }
        if (!reclaim.revokedLinks().isEmpty() || reclaim.deletedDbLinks() > 0) {
            plugin.getPlayer(officialUsername).ifPresent(existing -> {
                if (existing.isOnline()
                        && !existing.getUniqueId().equals(officialUuid)
                        && kickedUuids.add(existing.getUniqueId())) {
                    existing.kickMiniMessage(kickMessage);
                }
            });
        }
        return kickedUuids;
    }

    private CompletableFuture<LoginOutcome> finishPrepareSessionOnLogin(
            UUID uuid,
            String username,
            String ip,
            boolean onlineMode,
            boolean isFloodgatePlayer,
            boolean isFloodgateId,
            PendingPreLogin pending,
            boolean isActualBedrock,
            boolean hasPendingSjb,
            Set<UUID> reclaimedKickedUuids
    ) {
        // Session takeover / collision check (only after online-mode encryption has completed if Official)
        Optional<PlatformPlayer> existingOpt = plugin.getPlayer(username);
        if (existingOpt.isPresent() && existingOpt.get().isOnline()) {
            PlatformPlayer existing = existingOpt.get();
            if (!reclaimedKickedUuids.contains(existing.getUniqueId())) {
                boolean isExistingBedrock = bedrockSyncService != null
                        && (bedrockSyncService.isActiveLinkedBedrock(existing.getUniqueId()) || floodgateService.isBedrockPlayer(existing.getUniqueId()));
                if (isExistingBedrock && !isActualBedrock) {
                    if (activityLogService != null) {
                        activityLogService.markSkipQuitLogout(existing.getUniqueId());
                        activityLogService.log(
                                ActivityEventType.SJB_SESSION_TAKEOVER,
                                existing.getUniqueId(),
                                existing.getName(),
                                null,
                                null,
                                existing.getIp(),
                                "Java took over Bedrock"
                        );
                    }
                    existing.kickMiniMessage(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                            "<gray>You were disconnected because your account logged in from another location.</gray>"
                    );
                    if (bedrockSyncService != null) {
                        bedrockSyncService.removeActiveLinkedBedrock(existing.getUniqueId(), username);
                    }
                    plugin.getLogger().info("[SJB Guard] Java player " + username + " initiated session takeover. Disconnecting in-game Bedrock player.");
                } else if (!isActualBedrock) {
                    return CompletableFuture.completedFuture(LoginOutcome.deny(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                            "<red>An account with this username is already connected to the server.</red>"
                    ));
                }
            }
        }

        if (bedrockSyncService != null && bedrockSyncService.isBedrockLoginInProgress(username) && !hasPendingSjb) {
            return CompletableFuture.completedFuture(LoginOutcome.deny(
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>Your account is currently logging in from Bedrock Edition.</yellow><newline>" +
                    "<gray>Please wait a few moments for the Bedrock session to finish connecting.</gray>"
            ));
        }

        // Checkpoint 2 & 4 for linked Bedrock connections
        Optional<BedrockLink> optLink = bedrockSyncService != null ? bedrockSyncService.getCachedLinkByJavaUuid(uuid) : Optional.empty();
        if (isActualBedrock && (hasPendingSjb || optLink.isPresent())) {
            if (hasPendingSjb && !bedrockSyncService.validatePendingHandshake(uuid, username)) {
                bedrockSyncService.cancelPendingHandshake(uuid);
                return CompletableFuture.completedFuture(LoginOutcome.deny(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>Fatal Security Error: Linked identity verification failed during login!</red>"
                ));
            }
            if (optLink.isEmpty() || !isFloodgatePlayer) {
                if (bedrockSyncService != null) bedrockSyncService.cancelPendingHandshake(uuid);
                return CompletableFuture.completedFuture(LoginOutcome.deny(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>Fatal Security Error: SJB link or Floodgate identity mismatch!</red>"
                ));
            }
            BedrockLink link = optLink.get();
            if (!uuid.equals(link.javaUuid()) || !username.equalsIgnoreCase(link.javaUsername())) {
                bedrockSyncService.cancelPendingHandshake(uuid);
                return CompletableFuture.completedFuture(LoginOutcome.deny(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>Fatal Security Error: Player UUID or username does not match linked Java identity!</red>"
                ));
            }

            bedrockSyncService.markActiveLinkedBedrock(uuid, username);
            return authRepository.findByUuid(link.javaUuid()).thenApply(optJava -> {
                boolean isOfficial = optJava.isPresent() && optJava.get().getAccountType() == AccountType.OFFICIAL;
                boolean isRegistered = optJava.isPresent() && optJava.get().isRegistered();
                boolean hasActiveSession = optJava.isPresent() && optJava.get().isSessionActive(ip);
                boolean authenticated = isOfficial || hasActiveSession;
                AccountType accountType = isOfficial ? AccountType.OFFICIAL : AccountType.CRACK;

                ProxyAuthSession session = new ProxyAuthSession(
                        uuid, username, ip, accountType, authenticated, isRegistered,
                        false, true, link.javaUsername(), link.bedrockName()
                );
                sessions.put(uuid, session);
                if (authenticated && activityLogService != null) {
                    activityLogService.log(
                            ActivityEventType.SJB_LOGIN,
                            uuid,
                            username,
                            null,
                            null,
                            ip,
                            isOfficial ? "OFFICIAL" : "CRACK Auto-Login"
                    );
                }
                logPreparedSession(session);
                return LoginOutcome.allow(session);
            });
        }

        if (isActualBedrock) {
            String xuid = pending != null && pending.bedrockXuid() != null ? pending.bedrockXuid() : floodgateService.getBedrockXuid(uuid);
            Timestamp now = new Timestamp(System.currentTimeMillis());
            AuthPlayer bedrockPlayer = new AuthPlayer(uuid, username, AccountType.BEDROCK, null, false, xuid, null, now, now, ip);
            authRepository.saveOrUpdate(bedrockPlayer);

            ProxyAuthSession session = new ProxyAuthSession(
                    uuid, username, ip, AccountType.BEDROCK, true, false, false, false, null, username
            );
            sessions.put(uuid, session);
            if (activityLogService != null) {
                activityLogService.log(ActivityEventType.LOGIN, uuid, username, null, null, ip, "BEDROCK");
            }
            logPreparedSession(session);
            return CompletableFuture.completedFuture(LoginOutcome.allow(session));
        }

        if (bedrockSyncService != null) {
            bedrockSyncService.removeActiveLinkedBedrock(uuid);
        }

        boolean isOfficial = onlineMode
                || (pending != null && pending.accountType() == AccountType.OFFICIAL)
                || uuid.version() == 4;
        if (isOfficial) {
            Timestamp now = new Timestamp(System.currentTimeMillis());
            AuthPlayer officialPlayer = new AuthPlayer(uuid, username, AccountType.OFFICIAL, null, true, null, null, now, now, ip);
            return authRepository.saveOrUpdate(officialPlayer).thenApply(v -> {
                ProxyAuthSession session = new ProxyAuthSession(
                        uuid, username, ip, AccountType.OFFICIAL, true, true, false, false, null, null
                );
                sessions.put(uuid, session);
                if (activityLogService != null) {
                    activityLogService.log(ActivityEventType.LOGIN, uuid, username, null, null, ip, "OFFICIAL");
                }
                logPreparedSession(session);
                return LoginOutcome.allow(session);
            });
        }

        boolean flaggedOfficial = pending != null && pending.flaggedOfficial();
        return authRepository.findByUuid(uuid).thenApply(optDb -> {
            boolean isRegistered = optDb.isPresent() && optDb.get().isRegistered();
            boolean tosAccepted = optDb.isPresent() && optDb.get().isTosAccepted();
            boolean hasActiveSession = optDb.isPresent() && optDb.get().isSessionActive(ip);
            boolean effectiveFlaggedOfficial = flaggedOfficial && !isRegistered && !tosAccepted;
            if (effectiveFlaggedOfficial) {
                plugin.getLogger().warning(username + " detected as CRACK launcher using an OFFICIAL username!");
            }
            ProxyAuthSession session = new ProxyAuthSession(
                    uuid, username, ip, AccountType.CRACK, hasActiveSession, isRegistered,
                    effectiveFlaggedOfficial, false, null, null, hideInventory
            );
            sessions.put(uuid, session);
            if (hasActiveSession && activityLogService != null) {
                activityLogService.log(ActivityEventType.LOGIN, uuid, username, null, null, ip, "CRACK Auto-Login");
            }
            logPreparedSession(session);
            return LoginOutcome.allow(session);
        });
    }

    private void logPreparedSession(ProxyAuthSession session) {
        plugin.debug("Login", session.getUsername() + " (" + session.getPlayerUuid() + ") -> type="
                + session.getAccountType() + ", auth=" + session.isAuthenticated()
                + ", reg=" + session.isRegistered() + ", sjb=" + session.isSjbLinked());
    }

    public void activateSessionOnPostLogin(PlatformPlayer player) {
        ProxyAuthSession session = sessions.get(player.getUniqueId());
        if (session == null) {
            player.kickMiniMessage(getServiceUnavailableMessage());
            return;
        }

        if (altDetectionService != null) {
            if (session.isAuthenticated()) {
                altDetectionService.trackJoin(player, session.getIp());
            } else {
                altDetectionService.trackLimboPreAuth(player, session.getIp());
            }
        }

        if (!session.isAuthenticated()) {
            scheduleLimboTimers(player, session);
            if (!isBridgeEnabled()) {
                sendLimboPrompt(player, session.isRegistered());
            }
        } else {
            if (!isBridgeEnabled()) {
                sendStandaloneWelcomeSummary(player, session);
            }
            notifyAdminIfUpdateAvailable(player);
        }
    }

    public void onServerPostConnect(PlatformPlayer player) {
        ProxyAuthSession session = sessions.get(player.getUniqueId());
        if (session == null) {
            return;
        }
        if (!session.isAuthenticated() && session.isInConfigDialog()) {
            session.setInConfigDialog(false);
            scheduleLimboTimers(player, session);
        }
        sendAuthStateToBackend(session);
        if (session.isAuthenticated() && session.consumeConfigDialogAutoSend()) {
            session.cancelTasks();
            if (altDetectionService != null) {
                altDetectionService.trackJoin(player, session.getIp());
            }
            notifyAdminIfUpdateAvailable(player);
            if (autoSendServer != null && !autoSendServer.isBlank()) {
                messenger.connectPlayer(player.getUniqueId(), autoSendServer);
            }
        }
    }

    public void sendAuthStateToBackend(ProxyAuthSession session) {
        if (!isBridgeEnabled() || session == null) {
            return;
        }
        byte[] payload = bridgeCodec.encodeAuthState(session.toBridgeAuthState());
        messenger.sendToCurrentBackend(session.getPlayerUuid(), payload);
        plugin.debug("Bridge", "Sent AUTH_STATE for " + session.getUsername()
                + " (auth=" + session.isAuthenticated() + ", reg=" + session.isRegistered() + ")");
    }

    public void dispatchHandoffKick(UUID playerUuid, String miniMessageReason) {
        if (!isBridgeEnabled()) {
            return;
        }
        byte[] payload = bridgeCodec.encodeDetail(BridgeMessageType.HANDOFF_KICK, playerUuid, miniMessageReason);
        messenger.sendToCurrentBackend(playerUuid, payload);
        plugin.debug("Bridge", "Sent HANDOFF_KICK for " + playerUuid);
    }

    public void handleBackendBridgeMessage(UUID carrierUuid, byte[] rawPayload) {
        handleBackendBridgeMessage(carrierUuid, null, rawPayload, null);
    }

    public void handleBackendBridgeMessage(
            UUID carrierUuid,
            String sourceServerName,
            byte[] rawPayload,
            Consumer<byte[]> directReplySink
    ) {
        if (!isBridgeEnabled() || rawPayload == null) {
            return;
        }
        try {
            BridgeCodec.DecodedBridgeMessage decoded = bridgeCodec.decode(rawPayload);
            if (decoded.type() == BridgeMessageType.TOS_ACCEPTED && decoded.targetUuid() != null) {
                authRepository.setTosAccepted(decoded.targetUuid(), true);
                if (activityLogService != null) {
                    ProxyAuthSession tosSession = sessions.get(decoded.targetUuid());
                    String tosName = tosSession != null ? tosSession.getUsername()
                            : plugin.getPlayer(decoded.targetUuid()).map(PlatformPlayer::getName).orElse("UNKNOWN");
                    String tosIp = tosSession != null ? tosSession.getIp() : null;
                    activityLogService.log(ActivityEventType.TOS_ACCEPT, decoded.targetUuid(), tosName, null, null, tosIp, "Via Bridge");
                }
                plugin.debug("Bridge", "Recorded TOS_ACCEPTED via signed bridge for " + decoded.targetUuid());
            } else if (decoded.type() == BridgeMessageType.CONFIG_STATE_REQUEST && decoded.configStateRequest() != null) {
                if (!isAuthorizedConfigServer(sourceServerName)) {
                    plugin.getLogger().warning("[Bridge Security] Rejected CONFIG_STATE_REQUEST from unauthorized server '"
                            + sourceServerName + "' for carrier " + carrierUuid);
                    return;
                }
                handleConfigStateRequest(carrierUuid, decoded.configStateRequest(), directReplySink);
            } else if (decoded.type() == BridgeMessageType.CONFIG_AUTH_SUBMIT && decoded.configAuthSubmit() != null) {
                if (!isAuthorizedConfigServer(sourceServerName)) {
                    plugin.getLogger().warning("[Bridge Security] Rejected CONFIG_AUTH_SUBMIT from unauthorized server '"
                            + sourceServerName + "' for carrier " + carrierUuid);
                    return;
                }
                handleConfigAuthSubmit(carrierUuid, decoded.configAuthSubmit(), directReplySink);
            }
        } catch (SecurityException se) {
            plugin.getLogger().warning("[Bridge Security] Rejected invalid backend bridge message (carrier " + carrierUuid + "): " + se.getMessage());
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "[Bridge] Error decoding backend bridge message", e);
        }
    }

    private boolean isAuthorizedConfigServer(String sourceServerName) {
        return sourceServerName != null && ProxyRoutingPolicy.isAuthServer(sourceServerName, authServers);
    }

    private void sendConfigReply(UUID carrierUuid, Consumer<byte[]> directReplySink, byte[] payload) {
        if (payload == null) {
            return;
        }
        if (directReplySink != null) {
            directReplySink.accept(payload);
        } else {
            messenger.sendToCurrentBackend(carrierUuid, payload);
        }
    }

    private void sendConfigAuthResult(
            UUID carrierUuid,
            Consumer<byte[]> replySink,
            BridgeConfigRpc.ConfigAuthSubmit submit,
            BridgeConfigRpc.AuthStatus status,
            String message,
            long lockedSeconds
    ) {
        BridgeConfigRpc.ConfigAuthResult result = new BridgeConfigRpc.ConfigAuthResult(
                submit.requestId(),
                submit.playerUuid(),
                status,
                submit.action(),
                message != null ? message : "",
                lockedSeconds
        );
        sendConfigReply(carrierUuid, replySink, bridgeCodec.encodeConfigAuthResult(result));
    }

    private void handleConfigStateRequest(
            UUID carrierUuid,
            BridgeConfigRpc.ConfigStateRequest req,
            Consumer<byte[]> replySink
    ) {
        UUID uuid = req.playerUuid();
        ProxyAuthSession session = uuid != null ? sessions.get(uuid) : null;
        PluginConfig cfg = plugin.getConfig();

        String authUiModeRaw = cfg.getString("settings.cracked.auth-ui-mode", null);
        boolean dialogEnabled;
        String configuredMode;
        if (authUiModeRaw != null && !authUiModeRaw.isBlank()) {
            configuredMode = authUiModeRaw.trim().toUpperCase(Locale.ROOT);
            dialogEnabled = !"LIMBO".equals(configuredMode);
        } else {
            dialogEnabled = cfg.getBoolean("settings.cracked.pre-join-dialog.enabled", true);
            String legacyMode = cfg.getString("settings.cracked.pre-join-dialog.mode", "DIALOG");
            configuredMode = legacyMode != null ? legacyMode.trim().toUpperCase(Locale.ROOT) : "DIALOG";
        }

        boolean eligibleCrack = session != null && session.getAccountType() == AccountType.CRACK && !session.isSjbLinked();
        boolean authenticated = session != null && session.isAuthenticated();
        String effectiveMode = (dialogEnabled && eligibleCrack && !authenticated && !"LIMBO".equals(configuredMode))
                ? configuredMode : "LIMBO";

        long dialogTimeout = Math.max(15L, cfg.getLong(
                "settings.cracked.dialog-timeout-seconds",
                cfg.getLong("settings.cracked.pre-join-dialog.dialog-timeout-seconds", 120L)
        ));
        int maxPendingGlobal = Math.max(1, cfg.getInt(
                "settings.cracked.max-pending-config-global",
                cfg.getInt("settings.cracked.pre-join-dialog.max-pending-global", 60)
        ));
        int maxPendingPerIp = Math.max(1, cfg.getInt(
                "settings.cracked.max-pending-config-per-ip",
                cfg.getInt("settings.cracked.pre-join-dialog.max-pending-per-ip", 2)
        ));

        long lockRemaining = 0L;
        String lockHeadline = "";
        if (eligibleCrack && !authenticated) {
            lockRemaining = passwordLockoutGuard.getRemainingLockoutSeconds(session.getUsername());
            if (lockRemaining > 0L) {
                lockHeadline = "Too many incorrect password attempts.";
            } else if (!"LIMBO".equals(effectiveMode)) {
                session.setInConfigDialog(true);
                session.cancelTasks();
            }
        }

        BridgeConfigRpc.ConfigStateResponse response = new BridgeConfigRpc.ConfigStateResponse(
                req.requestId(),
                uuid,
                authenticated,
                session != null && session.isRegistered(),
                session != null && session.isFlaggedOfficial(),
                effectiveMode,
                dialogTimeout,
                maxPendingGlobal,
                maxPendingPerIp,
                lockRemaining,
                lockHeadline
        );
        sendConfigReply(carrierUuid, replySink, bridgeCodec.encodeConfigStateResponse(response));
        plugin.debug("Bridge", "Sent CONFIG_STATE_RESPONSE for " + (session != null ? session.getUsername() : uuid)
                + " (mode=" + effectiveMode + ", reg=" + response.registered() + ", lock=" + lockRemaining + "s)");
    }

    private void handleConfigAuthSubmit(
            UUID carrierUuid,
            BridgeConfigRpc.ConfigAuthSubmit submit,
            Consumer<byte[]> replySink
    ) {
        String action = submit.action() != null ? submit.action().trim().toUpperCase(Locale.ROOT) : "";
        UUID uuid = submit.playerUuid();
        ProxyAuthSession session = uuid != null ? sessions.get(uuid) : null;

        if ("DISCONNECT".equals(action)) {
            if (session != null) {
                session.setInConfigDialog(false);
                session.cancelTasks();
            }
            if (uuid != null && activityLogService != null) {
                activityLogService.markSkipQuitLogout(uuid);
            }
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.DISCONNECT,
                    "You chose to disconnect from the server.", 0L);
            return;
        }

        if (session == null || submit.username() == null || !session.getUsername().equalsIgnoreCase(submit.username())
                || session.getAccountType() != AccountType.CRACK || session.isSjbLinked()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Authentication session expired. Please reconnect.", 0L);
            return;
        }
        if (session.isAuthenticated()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.SUCCESS,
                    "Already authenticated.", 0L);
            return;
        }

        String clientIp = session.getIp();
        switch (action) {
            case "REGISTER" -> processConfigRegister(carrierUuid, session, clientIp, submit, replySink);
            case "LOGIN" -> processConfigLogin(carrierUuid, session, clientIp, submit, replySink);
            case "RESET_PASSWORD" -> processConfigResetPassword(carrierUuid, session, clientIp, submit, replySink);
            default -> sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Unknown authentication action.", 0L);
        }
    }

    private void processConfigRegister(
            UUID carrierUuid,
            ProxyAuthSession session,
            String clientIp,
            BridgeConfigRpc.ConfigAuthSubmit submit,
            Consumer<byte[]> replySink
    ) {
        if (session.isRegistered()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "This account is already registered. Please log in instead.", 0L);
            return;
        }
        if (session.isFlaggedOfficial() && !submit.flag()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "You must accept the Official Username Notice & ToS checkbox before registering.", 0L);
            return;
        }
        String password = submit.secretInput1() != null ? submit.secretInput1() : "";
        String confirm = submit.secretInput2() != null ? submit.secretInput2() : "";
        if (!password.equals(confirm)) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Password confirmation does not match!", 0L);
            return;
        }
        Optional<String> validationError = AuthService.validateNewPassword(plugin, password, session.getUsername());
        if (validationError.isPresent()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    validationError.get(), 0L);
            return;
        }

        UUID uuid = session.getPlayerUuid();
        String username = session.getUsername();
        authRepository.findByUuid(uuid).thenCompose(optExisting -> {
            if (optExisting.isPresent() && optExisting.get().isRegistered()) {
                return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                        submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.RETRY, submit.action(),
                        "This account is already registered. Please log in instead.", 0L
                ));
            }
            return CompletableFuture.supplyAsync(
                    () -> BCrypt.hashpw(password, BCrypt.gensalt(10)),
                    PluginExecutors.safeBcryptExecutor(plugin)
            ).thenCompose(hash -> {
                int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                long nowMillis = System.currentTimeMillis();
                Timestamp now = new Timestamp(nowMillis);
                Timestamp sessionExpiry = new Timestamp(nowMillis + (sessionHours * 3600L * 1000L));
                boolean existingTos = optExisting.isPresent() && optExisting.get().isTosAccepted();
                boolean acceptedTosNow = session.isFlaggedOfficial() && submit.flag();
                AuthPlayer newPlayer = new AuthPlayer(
                        uuid, username, AccountType.CRACK, hash, false, null,
                        sessionExpiry, now, now, clientIp, existingTos || acceptedTosNow
                );
                return authRepository.saveOrUpdate(newPlayer).thenApply(v -> {
                    session.setRegistered(true);
                    session.markAuthenticatedViaConfigDialog();
                    transferGuardStates.remove(uuid);
                    if (activityLogService != null) {
                        if (acceptedTosNow && !existingTos) {
                            activityLogService.log(ActivityEventType.TOS_ACCEPT, uuid, username, null, null, clientIp, "Via Pre-Join Dialog");
                        }
                        activityLogService.log(ActivityEventType.REGISTER, uuid, username, null, null, clientIp, "CRACK (Pre-Join Dialog)");
                    }
                    return new BridgeConfigRpc.ConfigAuthResult(
                            submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.SUCCESS, submit.action(),
                            "Registration successful.", 0L
                    );
                });
            });
        }).whenComplete((res, err) -> {
            if (err != null) {
                plugin.getLogger().log(Level.SEVERE, "[Bridge] Error during config REGISTER for " + username, err);
                sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                        "Registration failed due to internal error. Please try again.", 0L);
            } else {
                sendConfigReply(carrierUuid, replySink, bridgeCodec.encodeConfigAuthResult(res));
            }
        });
    }

    private void processConfigLogin(
            UUID carrierUuid,
            ProxyAuthSession session,
            String clientIp,
            BridgeConfigRpc.ConfigAuthSubmit submit,
            Consumer<byte[]> replySink
    ) {
        String username = session.getUsername();
        long remainingLock = passwordLockoutGuard.getRemainingLockoutSeconds(username);
        if (remainingLock > 0L) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.LOCKED,
                    "Too many incorrect password attempts.", remainingLock);
            return;
        }
        if (!session.isRegistered()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "This account is not registered yet.", 0L);
            return;
        }

        UUID uuid = session.getPlayerUuid();
        String password = submit.secretInput1() != null ? submit.secretInput1() : "";
        authRepository.findByUuid(uuid).thenCompose(optExisting -> {
            if (optExisting.isEmpty() || !optExisting.get().isRegistered() || optExisting.get().getPasswordHash() == null) {
                return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                        submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.RETRY, submit.action(),
                        "Account credentials unavailable. Please contact staff.", 0L
                ));
            }
            String storedHash = optExisting.get().getPasswordHash();
            return CompletableFuture.supplyAsync(() -> {
                try {
                    return BCrypt.checkpw(password, storedHash);
                } catch (Exception e) {
                    return false;
                }
            }, PluginExecutors.safeBcryptExecutor(plugin)).thenCompose(matches -> {
                if (!matches) {
                    int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS);
                    UsernameLockoutGuard.FailureOutcome outcome = passwordLockoutGuard.recordFailure(username, maxAttempts);
                    if (activityLogService != null) {
                        activityLogService.log(ActivityEventType.PASSWORD_FAIL_ATTEMPT, uuid, username, null, null, clientIp,
                                "Pre-Join Dialog attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts());
                        if (outcome.triggeredKick()) {
                            activityLogService.markSkipQuitLogout(uuid);
                            activityLogService.log(ActivityEventType.LOGIN_LOCKOUT, uuid, username, null, null, clientIp,
                                    "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                                            + " (" + outcome.attemptsInCycle() + " attempts)");
                        }
                    }
                    if (outcome.triggeredKick()) {
                        return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                                submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.LOCKED, submit.action(),
                                "Too many incorrect password attempts.", outcome.lockDurationSeconds()
                        ));
                    }
                    return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                            submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.RETRY, submit.action(),
                            "Incorrect password! Attempts: " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts(), 0L
                    ));
                }

                passwordLockoutGuard.clearSuccess(username);
                int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600L * 1000L));
                return authRepository.updateSessionExpiry(uuid, clientIp, sessionExpiry).thenApply(v -> {
                    session.markAuthenticatedViaConfigDialog();
                    session.resetFailedAttempts();
                    transferGuardStates.remove(uuid);
                    if (activityLogService != null) {
                        activityLogService.log(ActivityEventType.LOGIN, uuid, username, null, null, clientIp, "CRACK (Pre-Join Dialog)");
                    }
                    return new BridgeConfigRpc.ConfigAuthResult(
                            submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.SUCCESS, submit.action(),
                            "Login successful.", 0L
                    );
                });
            });
        }).whenComplete((res, err) -> {
            if (err != null) {
                plugin.getLogger().log(Level.SEVERE, "[Bridge] Error during config LOGIN for " + username, err);
                sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                        "Login failed due to internal error. Please try again.", 0L);
            } else {
                sendConfigReply(carrierUuid, replySink, bridgeCodec.encodeConfigAuthResult(res));
            }
        });
    }

    private void processConfigResetPassword(
            UUID carrierUuid,
            ProxyAuthSession session,
            String clientIp,
            BridgeConfigRpc.ConfigAuthSubmit submit,
            Consumer<byte[]> replySink
    ) {
        String username = session.getUsername();
        if (resetCodeGuard != null) {
            long lockRemaining = resetCodeGuard.getRemainingLockoutSeconds(username);
            if (lockRemaining > 0L) {
                sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.LOCKED,
                        "Too many invalid password reset code attempts.", lockRemaining);
                return;
            }
        }
        if (passwordResetRepository == null || resetCodeGuard == null) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Password reset via code is unavailable on this proxy.", 0L);
            return;
        }
        if (!session.isRegistered()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "This account is not registered yet.", 0L);
            return;
        }
        String rawCode = submit.secretInput1() != null ? submit.secretInput1().trim() : "";
        String newPassword = submit.secretInput2() != null ? submit.secretInput2() : "";
        String repeatPassword = submit.secretInput3() != null ? submit.secretInput3() : "";
        if (rawCode.isEmpty()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Please enter a valid reset code from an administrator.", 0L);
            return;
        }
        if (!newPassword.equals(repeatPassword)) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    "Password confirmation does not match!", 0L);
            return;
        }
        Optional<String> validationError = AuthService.validateNewPassword(plugin, newPassword, username);
        if (validationError.isPresent()) {
            sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                    validationError.get(), 0L);
            return;
        }

        UUID uuid = session.getPlayerUuid();
        passwordResetRepository.consumeValidCode(uuid, rawCode).thenCompose(consumed -> {
            if (!consumed) {
                UsernameLockoutGuard.FailureOutcome outcome = resetCodeGuard.recordFailure(username, ResetCodeGuard.MAX_ATTEMPTS_PER_CYCLE);
                if (activityLogService != null) {
                    activityLogService.log(ActivityEventType.RESET_CODE_FAIL_ATTEMPT, uuid, username, null, null, clientIp,
                            "Pre-Join Dialog attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts());
                    if (outcome.triggeredKick()) {
                        activityLogService.markSkipQuitLogout(uuid);
                        activityLogService.log(ActivityEventType.RESET_CODE_LOCKOUT, uuid, username, null, null, clientIp,
                                "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                                        + " (" + outcome.attemptsInCycle() + " attempts)");
                    }
                }
                if (outcome.triggeredKick()) {
                    return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                            submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.LOCKED, submit.action(),
                            "Too many invalid password reset code attempts.", outcome.lockDurationSeconds()
                    ));
                }
                return CompletableFuture.completedFuture(new BridgeConfigRpc.ConfigAuthResult(
                        submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.RETRY, submit.action(),
                        "Invalid or expired reset code! Attempts: " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts(), 0L
                ));
            }
            return CompletableFuture.supplyAsync(
                    () -> BCrypt.hashpw(newPassword, BCrypt.gensalt(10)),
                    PluginExecutors.safeBcryptExecutor(plugin)
            ).thenCompose(hash -> authRepository.updatePassword(uuid, hash)
                    .thenCompose(v -> authRepository.clearSession(uuid))
            ).thenApply(v -> {
                resetCodeGuard.clearSuccess(username);
                passwordLockoutGuard.clearSuccess(username);
                if (activityLogService != null) {
                    activityLogService.log(ActivityEventType.RESET_PASSWORD, uuid, username, null, null, clientIp,
                            "Password reset via Pre-Join Dialog");
                }
                return new BridgeConfigRpc.ConfigAuthResult(
                        submit.requestId(), uuid, BridgeConfigRpc.AuthStatus.RESET_OK, submit.action(),
                        "Password updated! Please log in with your new password.", 0L
                );
            });
        }).whenComplete((res, err) -> {
            if (err != null) {
                plugin.getLogger().log(Level.SEVERE, "[Bridge] Error during config RESET_PASSWORD for " + username, err);
                sendConfigAuthResult(carrierUuid, replySink, submit, BridgeConfigRpc.AuthStatus.RETRY,
                        "Password reset failed due to internal error. Please try again.", 0L);
            } else {
                sendConfigReply(carrierUuid, replySink, bridgeCodec.encodeConfigAuthResult(res));
            }
        });
    }

    public void handleDisconnect(UUID uuid, String ip, String username) {
        transferGuardStates.remove(uuid);
        ProxyAuthSession removed = sessions.remove(uuid);
        if (removed != null) {
            removed.cancelTasks();
            if (removed.isAuthenticated() && activityLogService != null && !activityLogService.consumeSkipQuitLogout(uuid)) {
                activityLogService.log(
                        removed.isSjbLinked() ? ActivityEventType.SJB_LOGOUT : ActivityEventType.LOGOUT,
                        uuid,
                        username,
                        null,
                        null,
                        ip,
                        "Disconnect"
                );
            }
        }
        releaseLoginLock(buildLockKey(ip, username));
        pendingPreLogins.remove(buildLockKey(ip, username));
        if (altDetectionService != null) {
            altDetectionService.trackQuit(uuid);
        }
        if (bedrockSyncService != null) {
            bedrockSyncService.removeActiveLinkedBedrock(uuid, username);
        }
        plugin.debug("Disconnect", username + " (" + uuid + ") session cleaned up");
    }

    private void scheduleLimboTimers(PlatformPlayer player, ProxyAuthSession session) {
        if (session.isInConfigDialog()) {
            return;
        }
        UUID uuid = player.getUniqueId();
        int timeoutSeconds = Math.max(10, plugin.getConfig().getInt("settings.cracked.timeout-seconds", 250));

        CancellableTask reminderTask = null;
        if (!isBridgeEnabled()) {
            reminderTask = plugin.runAsyncTimer(() -> {
                if (isUnauthenticated(uuid) && player.isOnline()) {
                    if (session.isRegistered()) {
                        ChatUI.sendWarning(player, "Please log in using: <yellow><b>/login <password></b></yellow>");
                    } else {
                        ChatUI.sendWarning(player, "Please register using: <yellow><b>/register <password> <confirmPassword></b></yellow>");
                    }
                    sendLimboTitle(player, session.isRegistered());
                }
            }, 10L, 10L);
        }

        final long deadlineMillis = System.currentTimeMillis() + (timeoutSeconds * 1000L);
        final String timeoutKickMsg = plugin.getConfig().getString("messages.timeout-kick",
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<gray>Authentication timed out (" + timeoutSeconds + " seconds).</gray><newline>" +
                "<white>Please reconnect and log in promptly.</white>")
                .replace("{timeout}", String.valueOf(timeoutSeconds));

        CancellableTask timeoutTask = plugin.runAsyncTimer(() -> {
            if (!isUnauthenticated(uuid) || !player.isOnline() || session.isInConfigDialog()) {
                session.cancelTasks();
                return;
            }
            if (System.currentTimeMillis() >= deadlineMillis) {
                session.cancelTasks();
                if (activityLogService != null) {
                    activityLogService.markSkipQuitLogout(uuid);
                    activityLogService.log(
                            session.isSjbLinked() ? ActivityEventType.SJB_AUTH_TIMEOUT : ActivityEventType.AUTH_TIMEOUT,
                            uuid,
                            player.getName(),
                            null,
                            null,
                            player.getIp(),
                            "Limbo timeout"
                    );
                }
                if (isBridgeEnabled()) {
                    dispatchHandoffKick(uuid, timeoutKickMsg);
                }
                messenger.disconnectPlayer(uuid, timeoutKickMsg);
            }
        }, 1L, 1L);

        session.setLimboTasks(timeoutTask, reminderTask);
    }

    private void sendLimboPrompt(PlatformPlayer player, boolean registered) {
        if (registered) {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "ACCOUNT AUTHENTICATION");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK</yellow>");
            ChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/login <password></b></yellow> to play.</white>");
            ChatUI.sendFooter(player);
        } else {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "NEW REGISTRATION");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK</yellow>");
            ChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/register <password> <confirmPassword></b></yellow> to register.</white>");
            ChatUI.sendFooter(player);
        }
        sendLimboTitle(player, registered);
    }

    private void sendLimboTitle(PlatformPlayer player, boolean registered) {
        ProxyAuthSession session = sessions.get(player.getUniqueId());
        boolean bedrock = ChatUI.isBedrockSender(player)
                || (session != null && (session.getAccountType() == AccountType.BEDROCK || session.isSjbLinked()));
        String rawText = registered ? "LOGIN REQUIRED" : "REGISTER REQUIRED";
        String title = bedrock
                ? "<gold><b>" + rawText + "</b></gold>"
                : "<gradient:#f5af19:#e17055><b>" + rawText + "</b></gradient>";
        String subtitle = registered
                ? "<gray>Type <yellow><b>/login <password></b></yellow> to play</gray>"
                : "<gray>Type <yellow><b>/register <password> <confirm></b></yellow> to play</gray>";
        player.showTitleMiniMessage(title, subtitle, 300, 12_000, 500);
    }

    private void sendStandaloneWelcomeSummary(PlatformPlayer player, ProxyAuthSession session) {
        if (session.isSjbLinked() && session.getLinkedJavaName() != null) {
            AuthWelcomeTemplates.sendToPlatformPlayer(
                    player,
                    AuthWelcomeTemplates.linkedBedrock(
                            player.getName(),
                            session.getBedrockGamertag() != null ? session.getBedrockGamertag() : player.getName(),
                            session.getLinkedJavaName()
                    )
            );
        } else if (session.getAccountType() == AccountType.BEDROCK) {
            AuthWelcomeTemplates.sendToPlatformPlayer(player, AuthWelcomeTemplates.bedrock(player.getName()));
        } else if (session.getAccountType() == AccountType.OFFICIAL) {
            AuthWelcomeTemplates.sendToPlatformPlayer(player, AuthWelcomeTemplates.official(player.getName()));
        } else {
            boolean bedrock = session.getAccountType() == AccountType.BEDROCK || session.isSjbLinked();
            AuthWelcomeTemplates.sendToPlatformPlayer(player, AuthWelcomeTemplates.crackedAutoLogin(player.getName(), bedrock));
        }
    }

    public String getServiceUnavailableMessage() {
        return plugin.getConfig().getString("messages.service-unavailable",
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<gray>The authentication service is temporarily unavailable.</gray><newline>" +
                "<white>Please wait a moment and try reconnecting.</white>");
    }

    public String getThrottledMessage() {
        return plugin.getConfig().getString("messages.connection-throttled", DEFAULT_THROTTLED_MESSAGE);
    }

    private String getOfficialSpoofKickMessage() {
        return plugin.getConfig().getString("settings.official-spoof-kick-message",
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<gray>The account <b><yellow>{player}</yellow></b> is verified as an <gold><b>Official Account</b></gold>.</gray><newline>" +
                "<white>Please use the official Minecraft launcher to log in.</white>");
    }

    private static String buildLockKey(String ip, String username) {
        String cleanIp = (ip != null && !ip.isEmpty()) ? ip : "unknown";
        String cleanUser = username != null ? username.toLowerCase(Locale.ROOT) : "";
        return cleanIp + "|" + cleanUser;
    }

    private boolean tryAcquireLoginLock(String lockKey, long now) {
        if (activeLoginLocks.size() >= MAX_PENDING && !activeLoginLocks.containsKey(lockKey)) {
            activeLoginLocks.entrySet().removeIf(entry -> (now - entry.getValue()) > LOGIN_LOCK_TTL_MILLIS);
        }
        final boolean[] acquired = {false};
        activeLoginLocks.compute(lockKey, (key, existingTimestamp) -> {
            if (existingTimestamp == null || (now - existingTimestamp) > LOGIN_LOCK_TTL_MILLIS) {
                acquired[0] = true;
                return now;
            }
            return existingTimestamp;
        });
        return acquired[0];
    }

    private void releaseLoginLock(String lockKey) {
        if (lockKey != null) {
            activeLoginLocks.remove(lockKey);
        }
    }

    private void putPendingPreLogin(String key, PendingPreLogin entry) {
        if (pendingPreLogins.size() >= MAX_PENDING) {
            long now = System.currentTimeMillis();
            pendingPreLogins.entrySet().removeIf(e -> e.getValue().isExpired(now));
        }
        pendingPreLogins.put(key, entry);
    }
}

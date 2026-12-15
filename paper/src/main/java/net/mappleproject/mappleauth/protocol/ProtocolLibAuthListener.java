package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.PacketType;
import com.comphenix.protocol.ProtocolLibrary;
import com.comphenix.protocol.events.PacketAdapter;
import com.comphenix.protocol.events.PacketContainer;
import com.comphenix.protocol.events.PacketEvent;
import com.comphenix.protocol.wrappers.WrappedChatComponent;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.serializer.gson.GsonComponentSerializer;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.mojang.EncryptionUtil;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;

import static com.comphenix.protocol.PacketType.Login.Client.ENCRYPTION_BEGIN;
import static com.comphenix.protocol.PacketType.Login.Client.START;
import static com.comphenix.protocol.PacketType.Login.Server.DISCONNECT;

public class ProtocolLibAuthListener extends PacketAdapter implements ProtocolAuthHook {

    private static final int MAX_SESSIONS = 10_000;
    private static final int MAX_ACTIVE_LOGIN_LOCKS = 10_000;
    private static final long SESSION_MAX_AGE_MILLIS = 2 * 60 * 1000L;
    private static final long LOGIN_LOCK_TTL_MILLIS = 5_000L;
    private static final String DEFAULT_THROTTLED_MESSAGE =
            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
            "<yellow>Connection throttled.</yellow><newline>" +
            "<gray>Please wait a few moments before reconnecting.</gray>";

    private final MappleAuth plugin;
    private final Map<InetSocketAddress, LoginSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Long> activeLoginLocks = new ConcurrentHashMap<>();
    private final PreLoginRateLimiter rateLimiter;
    private final ScheduledTask cleanupTask;

    public ProtocolLibAuthListener(MappleAuth plugin) {
        super(params()
                .plugin(plugin)
                .types(START, ENCRYPTION_BEGIN)
                .optionAsync());
        this.plugin = plugin;

        boolean rateLimitEnabled = plugin.getConfig().getBoolean("settings.security.rate-limit.enabled", true);
        if (rateLimitEnabled) {
            int maxPerIp = plugin.getConfig().getInt("settings.security.rate-limit.max-per-ip-per-window", 8);
            long windowSeconds = plugin.getConfig().getLong("settings.security.rate-limit.per-ip-window-seconds", 10L);
            int maxGlobal = plugin.getConfig().getInt("settings.security.rate-limit.max-global-per-second", 120);
            this.rateLimiter = new PreLoginRateLimiter(maxPerIp, windowSeconds * 1000L, maxGlobal, 1000L);
        } else {
            this.rateLimiter = null;
        }

        this.cleanupTask = SchedulerUtil.runAsyncTimer(plugin, () -> {
            sessions.entrySet().removeIf(entry -> entry.getValue().isExpired(SESSION_MAX_AGE_MILLIS));

            long now = System.currentTimeMillis();
            activeLoginLocks.entrySet().removeIf(entry -> (now - entry.getValue()) > LOGIN_LOCK_TTL_MILLIS);
        }, 60L, 60L);
    }

    public void shutdown() {
        SchedulerUtil.cancel(cleanupTask);
    }

    public void releaseLoginLock(String ip, String username) {
        if (username != null) {
            activeLoginLocks.remove(buildLockKey(ip, username));
        }
    }

    static String buildLockKey(String ip, String username) {
        String cleanIp = (ip != null && !ip.isEmpty()) ? ip : "unknown";
        String cleanUser = username != null ? username.toLowerCase(Locale.ROOT) : "";
        return cleanIp + "|" + cleanUser;
    }

    private boolean tryAcquireLoginLock(String lockKey, long now) {
        if (activeLoginLocks.size() >= MAX_ACTIVE_LOGIN_LOCKS && !activeLoginLocks.containsKey(lockKey)) {
            activeLoginLocks.entrySet().removeIf(entry -> (now - entry.getValue()) > LOGIN_LOCK_TTL_MILLIS);
            trimMapIfFull(activeLoginLocks, MAX_ACTIVE_LOGIN_LOCKS);
        }
        final boolean[] acquired = {false};
        activeLoginLocks.compute(lockKey, (k, prev) -> {
            if (prev != null && (now - prev) < LOGIN_LOCK_TTL_MILLIS) {
                return prev;
            }
            acquired[0] = true;
            return now;
        });
        return acquired[0];
    }

    private void putSession(InetSocketAddress address, LoginSession session) {
        if (address == null) {
            return;
        }
        if (sessions.size() >= MAX_SESSIONS && !sessions.containsKey(address)) {
            sessions.entrySet().removeIf(entry -> entry.getValue().isExpired(SESSION_MAX_AGE_MILLIS));
            trimMapIfFull(sessions, MAX_SESSIONS);
        }
        sessions.put(address, session);
    }

    private static <K, V> void trimMapIfFull(Map<K, V> map, int maxCapacity) {
        if (map.size() < maxCapacity) {
            return;
        }
        int toRemove = Math.max(1, maxCapacity / 4);
        Iterator<K> it = map.keySet().iterator();
        while (it.hasNext() && toRemove > 0) {
            it.next();
            it.remove();
            toRemove--;
        }
    }

    private String getConnectionThrottledMessage() {
        return plugin.getConfig().getString("messages.connection-throttled", DEFAULT_THROTTLED_MESSAGE);
    }

    @Override
    public void onPacketReceiving(PacketEvent packetEvent) {
        if (packetEvent.isCancelled()) {
            return;
        }

        Player player = packetEvent.getPlayer();
        PacketType type = packetEvent.getPacketType();

        if (type == START) {
            onLoginStart(packetEvent, player);
        } else if (type == ENCRYPTION_BEGIN) {
            onEncryptionBegin(packetEvent, player);
        }
    }

    private void onLoginStart(PacketEvent packetEvent, Player player) {
        PacketContainer packet = packetEvent.getPacket();
        String username = packet.getStrings().read(0);
        if (username == null || username.trim().isEmpty()) {
            return;
        }

        if (plugin.isDatabaseLockdown()) {
            kickPlayer(player, plugin.getServiceUnavailableMessage());
            packetEvent.setCancelled(true);
            return;
        }

        InetSocketAddress address = player.getAddress();
        String ip = (address != null && address.getAddress() != null)
                ? address.getAddress().getHostAddress() : "";
        UUID clientUuid = packet.getUUIDs().readSafely(0);

        boolean floodgateEnabled = plugin.getFloodgateService().isFloodgateInstalled();
        boolean isBedrock = floodgateEnabled && (
                plugin.getFloodgateService().isFloodgateId(clientUuid)
                || isFloodgateChannel(player)
                || (plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().isPendingBedrockLogin(clientUuid, username))
        );

        if (isBedrock) {
            java.util.Optional<net.mappleproject.mappleauth.service.BedrockSyncService.PendingSjbSession> optPending =
                    plugin.getBedrockSyncService() != null ? plugin.getBedrockSyncService().getPendingBedrockLogin(clientUuid, username) : java.util.Optional.empty();

            String finalUsername;
            if (optPending.isPresent()) {
                finalUsername = optPending.get().javaUsername();
                packet.getStrings().write(0, finalUsername);
                plugin.debug("SJB", username + " is LINKED Bedrock player. Injected Java username into START packet: " + finalUsername);
            } else {
                String prefix = plugin.getFloodgateService().getPlayerPrefix();
                if (prefix == null || prefix.isEmpty()) {
                    prefix = ".";
                }
                finalUsername = username.startsWith(prefix) ? username : (prefix + username);
                packet.getStrings().write(0, finalUsername);
                plugin.debug(finalUsername + " is Bedrock player. Injected prefix into START packet.");
            }

            LoginSession session = new LoginSession(finalUsername);
            session.setAccountType(AccountType.BEDROCK);
            session.setAuthenticated(true);
            putSession(address, session);
            return;
        }

        LoginSession existingSession = address != null ? sessions.get(address) : null;
        if (existingSession != null && existingSession.isAuthenticated()) {
            plugin.debug("Passing verified START packet for " + username + " to Paper server.");
            return;
        }

        if (address != null) {
            sessions.remove(address);
        }

        boolean isExempt = plugin.getAltDetectionService() != null
                && plugin.getAltDetectionService().isExemptCached(clientUuid, username, ip);
        if (!isExempt && rateLimiter != null && !rateLimiter.allow(ip)) {
            kickPlayer(player, getConnectionThrottledMessage());
            packetEvent.setCancelled(true);
            return;
        }

        // PRIORITY CHECK 1: Guard against Java collision when Bedrock is in-transit (passing checkpoints)!
        if (plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().isBedrockLoginInProgress(username)) {
            plugin.getLogger().warning("[SJB Guard] Temporarily blocked incoming Java login for " + username + ": Bedrock login is currently in progress!");
            String kickMsg = "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>Your account is currently logging in from Bedrock Edition.</yellow><newline>" +
                    "<gray>Please wait a few moments for the Bedrock session to finish connecting.</gray>";
            releaseLoginLock(ip, username);
            kickPlayer(player, kickMsg);
            packetEvent.setCancelled(true);
            return;
        }

        // PRIORITY CHECK 2: Rapid Concurrent Login Mutex per (IP, Username) so external attackers cannot DoS real users
        if (!tryAcquireLoginLock(buildLockKey(ip, username), System.currentTimeMillis())) {
            plugin.debug("Concurrently blocked rapid login attempt for " + username + " from " + ip);
            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>A login attempt for this account is already in progress.</yellow><newline>" +
                    "<gray>Please wait a few seconds before trying again.</gray>");
            packetEvent.setCancelled(true);
            return;
        }

        // Tahan paket di processing pipeline ProtocolLib
        packetEvent.getAsyncMarker().incrementProcessingDelay();

        // Query non-blocking database lokal
        plugin.getAuthRepository().findByUsername(username).thenAcceptAsync(optDbPlayer -> {
            try {
                boolean isLockedOfficial = optDbPlayer.isPresent() && 
                        (optDbPlayer.get().isOfficialLocked() || optDbPlayer.get().getAccountType() == AccountType.OFFICIAL);

                if (isLockedOfficial) {
                    boolean isClientClaimingOnline = (clientUuid != null && clientUuid.version() == 4);
                    if (!isClientClaimingOnline) {
                        plugin.debug("Blocked cracked client trying to join locked official account: " + username);
                        if (plugin.getActivityLogService() != null) {
                            plugin.getActivityLogService().log(
                                    ActivityEventType.OFFICIAL_SPOOF_BLOCKED,
                                    clientUuid,
                                    username,
                                    null,
                                    null,
                                    ip,
                                    "Locked Official blocked cracked client"
                            );
                        }
                        String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<gray>The account <b><yellow>{player}</yellow></b> is verified as an <gold><b>Official Microsoft Account</b></gold>.</gray><newline>" +
                                "<white>Please use the official Minecraft launcher to log in.</white>")
                                .replace("{player}", username);
                        kickPlayer(player, kickMsg);
                        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                            packetEvent.setCancelled(true);
                        }
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                        return;
                    }

                    // FAST-PATH: Akun resmi terdaftar, langsung kirim Encryption Request
                    startOnlineEncryptionChallenge(packetEvent, player, address, username,
                            "Fast-path encryption sent for locked official player: " + username);
                    ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    return;
                }

                // Query non-blocking Mojang API (3-state: OFFICIAL / NOT_FOUND / UNAVAILABLE)
                plugin.getMojangService().lookupOfficialProfile(username).thenAcceptAsync(lookupResult -> {
                    try {
                        boolean allowCracked = plugin.getConfig().getBoolean("settings.allow-cracked-on-official-name",
                                plugin.getConfig().getBoolean("settings.allow-cracked-on-premium-name", true));

                        switch (lookupResult.status()) {
                            case OFFICIAL -> {
                                UUID mojangUuid = lookupResult.uuid();
                                boolean isClientClaimingOnline = (clientUuid != null && (clientUuid.equals(mojangUuid) || clientUuid.version() == 4));
                                if (isClientClaimingOnline) {
                                    startOnlineEncryptionChallenge(packetEvent, player, address, username,
                                            username + " (Official Launcher) is OFFICIAL candidate. Sent Mojang Encryption Request.");
                                } else if (allowCracked) {
                                    startCrackedSession(address, username, true);
                                    plugin.debug(username + " detected as CRACK launcher using an OFFICIAL username (deferring ToS/warning check to DB).");
                                } else {
                                    plugin.getLogger().warning(username + " blocked: strict anti-spoofing enabled in config.yml.");
                                    if (plugin.getActivityLogService() != null) {
                                        plugin.getActivityLogService().log(
                                                ActivityEventType.OFFICIAL_SPOOF_BLOCKED,
                                                clientUuid,
                                                username,
                                                null,
                                                null,
                                                ip,
                                                "Strict anti-spoof blocked cracked client"
                                        );
                                    }
                                    String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                            "<gray>This account is registered as an <gold><b>Official Account</b></gold>.</gray><newline>" +
                                            "<white>Please use the official launcher or choose another username.</white>")
                                            .replace("{player}", username);
                                    kickPlayer(player, kickMsg);
                                    synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                                        packetEvent.setCancelled(true);
                                    }
                                }
                            }
                            case UNAVAILABLE -> {
                                boolean isClientClaimingOnline = (clientUuid != null && clientUuid.version() == 4);
                                if (isClientClaimingOnline) {
                                    // Never route v4 Official claims to Crack during API outage; verify via hasJoined instead
                                    startOnlineEncryptionChallenge(packetEvent, player, address, username,
                                            username + " routed to Mojang sessionserver verification while profile API is unavailable.");
                                } else if (allowCracked) {
                                    startCrackedSession(address, username, false);
                                    plugin.debug(username + " entered cracked login while Mojang profile API is unavailable.");
                                } else {
                                    kickPlayer(player, getConnectionThrottledMessage());
                                    synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                                        packetEvent.setCancelled(true);
                                    }
                                }
                            }
                            case NOT_FOUND -> {
                                startCrackedSession(address, username, false);
                                plugin.debug(username + " is OFFLINE account. Proceeding with cracked login.");
                            }
                        }
                    } catch (Exception e) {
                        plugin.getLogger().log(Level.SEVERE, "Error checking Mojang UUID for " + username, e);
                        kickPlayer(player, getConnectionThrottledMessage());
                        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                            packetEvent.setCancelled(true);
                        }
                    } finally {
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    }
                });
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error checking username in database: " + username, e);
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void startOnlineEncryptionChallenge(PacketEvent packetEvent, Player player, InetSocketAddress address, String username, String debugLog) {
        byte[] verifyToken = EncryptionUtil.generateVerifyToken();
        LoginSession session = new LoginSession(username);
        session.setVerifyToken(verifyToken);
        session.setOfficialCandidate(true);
        putSession(address, session);

        PacketContainer encRequest = new PacketContainer(PacketType.Login.Server.ENCRYPTION_BEGIN);
        encRequest.getStrings().write(0, "");
        encRequest.getByteArrays().write(0, EncryptionUtil.getPublicKey().getEncoded());
        encRequest.getByteArrays().write(1, verifyToken);
        encRequest.getBooleans().writeSafely(0, true);

        ProtocolLibrary.getProtocolManager().sendServerPacket(player, encRequest);
        plugin.debug(debugLog);

        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
            packetEvent.setCancelled(true);
        }
    }

    private void startCrackedSession(InetSocketAddress address, String username, boolean flaggedOfficial) {
        LoginSession session = new LoginSession(username);
        session.setAccountType(AccountType.CRACK);
        session.setAuthenticated(true);
        session.setFlaggedCrackedUsingOfficial(flaggedOfficial);
        putSession(address, session);
    }

    private void onEncryptionBegin(PacketEvent packetEvent, Player player) {
        if (plugin.isDatabaseLockdown()) {
            kickPlayer(player, plugin.getServiceUnavailableMessage());
            packetEvent.setCancelled(true);
            return;
        }

        InetSocketAddress address = player.getAddress();
        LoginSession session = sessions.get(address);

        // Batalkan paket respon ini dari server vanilla Paper
        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
            packetEvent.setCancelled(true);
        }

        if (session == null || !session.isOfficialCandidate()) {
            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Invalid authentication session.</red>");
            ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            return;
        }

        packetEvent.getAsyncMarker().incrementProcessingDelay();

        SchedulerUtil.runAsync(plugin, () -> {
            try {
                PacketContainer packet = packetEvent.getPacket();
                byte[] encryptedSecret = packet.getByteArrays().read(0);
                byte[] encryptedToken = packet.getByteArrays().read(1);

                // 1. Dekripsi verify token dan verifikasi
                byte[] decryptedToken = EncryptionUtil.decryptRsa(encryptedToken);
                if (!Arrays.equals(session.getVerifyToken(), decryptedToken)) {
                    plugin.getLogger().warning("Token mismatch for " + session.getUsername());
                    kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Handshake verification failed (Token Mismatch).</red>");
                    ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    return;
                }

                // 2. Dekripsi shared secret
                byte[] sharedSecret = EncryptionUtil.decryptRsa(encryptedSecret);
                SecretKey loginKey = new SecretKeySpec(sharedSecret, "AES");

                // 3. Aktifkan enkripsi AES/CFB8 di socket Netty Paper
                Object networkManager = ConnectionReflectionAdapter.getNetworkManager(player);
                if (networkManager != null) {
                    boolean encOk = ConnectionReflectionAdapter.enableEncryption(networkManager, loginKey, plugin);
                    if (!encOk) {
                        kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Failed to enable Minecraft network encryption.</red>");
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                        return;
                    }
                }

                // 4. Hitung Minecraft SHA-1 server hash
                String serverHash = EncryptionUtil.computeServerHash("", sharedSecret, EncryptionUtil.getPublicKey());

                // 5. Verifikasi session ke Mojang Session Server secara non-blocking
                String ip = address.getAddress().getHostAddress();
                plugin.getMojangService().verifySession(session.getUsername(), serverHash, ip).thenAcceptAsync(result -> {
                    try {
                        if (result.verified() && result.onlineUuid() != null) {
                            UUID onlineUuid = result.onlineUuid();
                            String finalName = result.exactName() != null ? result.exactName() : session.getUsername();

                            session.setAuthenticated(true);
                            session.setAccountType(AccountType.OFFICIAL);
                            session.setOnlineUuid(onlineUuid);
                            session.setExactName(result.exactName());

                            plugin.debug(session.getUsername() + " SUCCESS Mojang verification! Assigning Online UUID: " + onlineUuid);

                            if (networkManager != null) {
                                ConnectionReflectionAdapter.setSpoofedData(networkManager, onlineUuid, result.texturesValue(), result.texturesSignature(), plugin);
                            }

                            plugin.getAuthRepository().saveOrUpdate(new AuthPlayer(
                                    onlineUuid,
                                    finalName,
                                    AccountType.OFFICIAL,
                                    null,
                                    true,
                                    null,
                                    null,
                                    new Timestamp(System.currentTimeMillis()),
                                    new Timestamp(System.currentTimeMillis()),
                                    ip
                            )).join();

                            reclaimConflictingSjbLinks(onlineUuid, finalName);

                            PacketContainer fakeStart = new PacketContainer(START);
                            fakeStart.getStrings().write(0, finalName);
                            fakeStart.getUUIDs().write(0, onlineUuid);
                            ProtocolLibrary.getProtocolManager().receiveClientPacket(player, fakeStart, false);
                        } else {
                            plugin.getLogger().warning("SPOOFING DETECTED! " + session.getUsername() + " failed Mojang session verification.");
                            if (plugin.getActivityLogService() != null) {
                                plugin.getActivityLogService().log(
                                        ActivityEventType.OFFICIAL_SPOOF_BLOCKED,
                                        null,
                                        session.getUsername(),
                                        null,
                                        null,
                                        ip,
                                        "Failed Mojang session verification"
                                );
                            }
                            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                    "<gray>This account is registered as an <gold><b>Official Account</b></gold>.</gray><newline>" +
                                    "<white>Please log in using an official Minecraft launcher!</white>");
                        }
                    } catch (Exception e) {
                        plugin.getLogger().log(Level.SEVERE, "Error finalizing Mojang verification for " + session.getUsername(), e);
                        kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<red>An error occurred while processing the Mojang session.</red>");
                    } finally {
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    }
                });
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error verifying encryption response for " + session.getUsername(), e);
                kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>An error occurred while verifying the Mojang session.</red>");
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void kickPlayer(Player player, String reason) {
        Component component = MiniMessage.miniMessage().deserialize(reason);
        try {
            String json = GsonComponentSerializer.gson().serialize(component);
            PacketContainer kickPacket = new PacketContainer(DISCONNECT);
            kickPacket.getChatComponents().write(0, WrappedChatComponent.fromJson(json));
            ProtocolLibrary.getProtocolManager().sendServerPacket(player, kickPacket);
        } catch (Exception ignored) {
        } finally {
            if (!player.getClass().getName().contains("TemporaryPlayer")) {
                try {
                    player.kick(component);
                } catch (Throwable ignored) {}
            }
        }
    }

    private void reclaimConflictingSjbLinks(UUID officialUuid, String officialUsername) {
        BedrockSyncService sjb = plugin.getBedrockSyncService();
        if (sjb == null) {
            return;
        }
        BedrockSyncService.ReclaimResult reclaim = sjb.reclaimOfficialUsername(officialUuid, officialUsername).join();
        if (reclaim.revokedLinks().isEmpty() && reclaim.deletedDbLinks() <= 0) {
            return;
        }

        Component kickComponent = MiniMessage.miniMessage()
                .deserialize(BedrockSyncService.buildOfficialClaimKickMiniMessage(officialUsername));
        List<CompletableFuture<Void>> kickFutures = new ArrayList<>();

        for (var revoked : reclaim.revokedLinks()) {
            plugin.getLogger().warning("[SJB Guard] Auto-unlinked stale SJB link (" + revoked.bedrockName()
                    + " -> " + revoked.javaUsername() + ", UUID " + revoked.javaUuid()
                    + ") because Official owner (" + officialUuid + ") claimed this username.");
            if (plugin.getActivityLogService() != null) {
                plugin.getActivityLogService().markSkipQuitLogout(revoked.javaUuid());
                plugin.getActivityLogService().log(
                        ActivityEventType.SJB_AUTO_UNSYNC,
                        revoked.javaUuid(),
                        revoked.javaUsername(),
                        null,
                        null,
                        null,
                        "Claimed by Official"
                );
            }
            Player target = Bukkit.getPlayer(revoked.javaUuid());
            if (target != null && target.isOnline()) {
                CompletableFuture<Void> kickDone = new CompletableFuture<>();
                SchedulerUtil.runEntity(plugin, target, () -> {
                    try {
                        if (target.isOnline()) {
                            target.kick(kickComponent);
                        }
                    } finally {
                        kickDone.complete(null);
                    }
                });
                kickFutures.add(kickDone);
            }
        }

        Player byName = Bukkit.getPlayerExact(officialUsername);
        if (byName != null && byName.isOnline() && !byName.getUniqueId().equals(officialUuid)
                && sjb.wasRecentlyReclaimed(byName.getUniqueId())) {
            CompletableFuture<Void> kickDone = new CompletableFuture<>();
            SchedulerUtil.runEntity(plugin, byName, () -> {
                try {
                    if (byName.isOnline()) {
                        byName.kick(kickComponent);
                    }
                } finally {
                    kickDone.complete(null);
                }
            });
            kickFutures.add(kickDone);
        }

        if (!kickFutures.isEmpty()) {
            try {
                CompletableFuture.allOf(kickFutures.toArray(new CompletableFuture[0])).get(2, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
        }
    }

    public LoginSession getSession(InetSocketAddress address) {
        return sessions.get(address);
    }

    public void removeSession(InetSocketAddress address) {
        if (address != null) {
            sessions.remove(address);
        }
    }

    public boolean isFloodgateChannel(Player player) {
        if (!plugin.getFloodgateService().isFloodgateInstalled()) {
            return false;
        }
        return ConnectionReflectionAdapter.isFloodgateChannel(player);
    }
}



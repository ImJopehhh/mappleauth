package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConfigRpc;
import net.mappleproject.mappleauth.common.bridge.BridgeMessageType;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.bridge.NonceReplayCache;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.ActivityLogRepository;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.database.PasswordResetRepository;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.ResetCodeGuard;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class ProxyConfigDialogSessionTest {

    private static final String SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef";

    private record TestHarness(
            ProxySessionManager manager,
            BridgeCodec codec,
            Map<UUID, AuthPlayer> store,
            List<ActivityEventType> loggedEvents,
            List<String> autoSendTargets,
            List<byte[]> backendPayloads,
            AtomicInteger scheduledTimerCalls,
            AtomicInteger cancelledTimerCalls,
            ResetCodeGuard resetCodeGuard
    ) {
    }

    private TestHarness createHarness(String autoSendServer, boolean resetCodeValid, boolean blockedPasswordCheck) {
        return createHarness(autoSendServer, resetCodeValid, blockedPasswordCheck, null);
    }

    private TestHarness createHarness(
            String autoSendServer,
            boolean resetCodeValid,
            boolean blockedPasswordCheck,
            PluginConfig customConfig
    ) {
        Map<UUID, AuthPlayer> store = new ConcurrentHashMap<>();
        List<ActivityEventType> loggedEvents = new CopyOnWriteArrayList<>();
        List<String> autoSendTargets = new ArrayList<>();
        List<byte[]> backendPayloads = new ArrayList<>();
        AtomicInteger scheduledTimerCalls = new AtomicInteger();
        AtomicInteger cancelledTimerCalls = new AtomicInteger();

        PluginConfig config = customConfig != null ? customConfig : new PluginConfig() {
            @Override public void reload() {}
            @Override public boolean getBoolean(String path, boolean def) {
                return switch (path) {
                    case "proxy.auth-lobby.enabled", "proxy.bridge.enabled" -> true;
                    case "settings.cracked.allow-on-official-username" -> true;
                    case "settings.cracked.block-username-as-password" -> true;
                    case "settings.cracked.pre-join-dialog.enabled" -> true;
                    default -> def;
                };
            }
            @Override public int getInt(String path, int def) {
                return switch (path) {
                    case "settings.cracked.timeout-seconds" -> 250;
                    case "settings.cracked.max-failed-attempts" -> 5;
                    case "settings.cracked.pre-join-dialog.max-pending-global" -> 60;
                    case "settings.cracked.pre-join-dialog.max-pending-per-ip" -> 2;
                    default -> def;
                };
            }
            @Override public long getLong(String path, long def) {
                return "settings.cracked.pre-join-dialog.dialog-timeout-seconds".equals(path) ? 120L : def;
            }
            @Override public String getString(String path, String def) {
                return switch (path) {
                    case "proxy.auth-lobby.shared-secret", "proxy.bridge.shared-secret" -> SECRET;
                    case "proxy.routing.auto-send-server" -> autoSendServer;
                    case "settings.cracked.pre-join-dialog.mode" -> "AUTO";
                    default -> def;
                };
            }
            @Override public List<String> getStringList(String path) {
                if ("proxy.routing.auth-servers".equals(path)) {
                    return List.of("auth", "lobby");
                }
                if ("settings.cracked.blocked-passwords".equals(path) && blockedPasswordCheck) {
                    return List.of("password");
                }
                return List.of();
            }
        };

        PlatformAdapter platform = new PlatformAdapter() {
            private final Logger logger = Logger.getLogger("ProxyConfigDialogSessionTest");
            @Override public Logger getLogger() { return logger; }
            @Override public Path getDataDirectory() { return Path.of("."); }
            @Override public PluginConfig getConfig() { return config; }
            @Override public PluginExecutors getExecutors() { return null; }
            @Override public boolean isProxy() { return true; }
            @Override public boolean isPluginEnabled(String pluginName) { return false; }
            @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
            @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
            @Override public Collection<? extends PlatformPlayer> getOnlinePlayers() { return List.of(); }
            @Override public void runAsync(Runnable task) { task.run(); }
            @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) {
                scheduledTimerCalls.incrementAndGet();
                return cancelledTimerCalls::incrementAndGet;
            }
            @Override public void broadcastWithPermission(String permission, String miniMessage) {}
        };

        DatabaseManager db = new DatabaseManager(platform);
        AuthRepository authRepo = new AuthRepository(platform, db) {
            @Override public CompletableFuture<Optional<AuthPlayer>> findByUuid(UUID uuid) {
                return CompletableFuture.completedFuture(Optional.ofNullable(store.get(uuid)));
            }
            @Override public CompletableFuture<Optional<AuthPlayer>> findByUsername(String username) {
                return CompletableFuture.completedFuture(store.values().stream()
                        .filter(p -> p.getUsername().equalsIgnoreCase(username))
                        .findFirst());
            }
            @Override public CompletableFuture<Void> saveOrUpdate(AuthPlayer player) {
                store.put(player.getUuid(), player);
                return CompletableFuture.completedFuture(null);
            }
            @Override public CompletableFuture<Void> updatePassword(UUID uuid, String newHash) {
                AuthPlayer existing = store.get(uuid);
                if (existing != null) {
                    existing.setPasswordHash(newHash);
                }
                return CompletableFuture.completedFuture(null);
            }
            @Override public CompletableFuture<Void> updateSessionExpiry(UUID uuid, String ip, Timestamp sessionExpiry) {
                AuthPlayer existing = store.get(uuid);
                if (existing != null) {
                    existing.setSessionExpiry(sessionExpiry);
                    existing.setLastIp(ip);
                }
                return CompletableFuture.completedFuture(null);
            }
            @Override public CompletableFuture<Void> clearSession(UUID uuid) {
                AuthPlayer existing = store.get(uuid);
                if (existing != null) {
                    existing.setSessionExpiry(null);
                }
                return CompletableFuture.completedFuture(null);
            }
        };

        PasswordResetRepository resetRepo = new PasswordResetRepository(platform, db) {
            @Override
            public CompletableFuture<Boolean> consumeValidCode(UUID targetUuid, String rawCode) {
                return CompletableFuture.completedFuture(resetCodeValid && "RESET123".equals(rawCode));
            }
        };

        ActivityLogRepository activityRepo = new ActivityLogRepository(platform, db);
        ActivityLogService activityLogService = new ActivityLogService(platform, activityRepo) {
            @Override
            public void log(
                    ActivityEventType eventType,
                    UUID playerUuid,
                    String playerName,
                    UUID actorUuid,
                    String actorName,
                    String ip,
                    String details
            ) {
                loggedEvents.add(eventType);
            }
        };

        BridgeCodec codec = new BridgeCodec(new HmacSigner(SECRET), new NonceReplayCache(30_000L, 1_000, System::currentTimeMillis));
        ProxyBridgeMessenger messenger = new ProxyBridgeMessenger() {
            @Override public void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload) {
                backendPayloads.add(signedPayload);
            }
            @Override public void connectPlayer(UUID playerUuid, String serverName) {
                autoSendTargets.add(serverName);
            }
            @Override public void disconnectPlayer(UUID playerUuid, String miniMessageReason) {}
        };
        MojangService mojangService = new MojangService(platform, null) {
            @Override public CompletableFuture<MojangLookupResult> lookupOfficialProfile(String username) {
                return CompletableFuture.completedFuture(MojangLookupResult.notFound());
            }
        };

        ProxySessionManager manager = new ProxySessionManager(
                platform, authRepo, mojangService, new FloodgateService(platform),
                null, null, codec, messenger, false
        );
        ResetCodeGuard resetCodeGuard = new ResetCodeGuard();
        manager.setActivityLogService(activityLogService);
        manager.setResetCodeGuard(resetCodeGuard);
        manager.setPasswordResetRepository(resetRepo);

        return new TestHarness(manager, codec, store, loggedEvents, autoSendTargets, backendPayloads,
                scheduledTimerCalls, cancelledTimerCalls, resetCodeGuard);
    }

    private PlatformPlayer mockPlayer(UUID uuid, String name) {
        return new PlatformPlayer() {
            @Override public UUID getUniqueId() { return uuid; }
            @Override public String getIp() { return "127.0.0.1"; }
            @Override public boolean isOnline() { return true; }
            @Override public void kickMiniMessage(String miniMessage) {}
            @Override public String getName() { return name; }
            @Override public boolean hasPermission(String permission) { return false; }
            @Override public void sendMiniMessage(String miniMessage) {}
        };
    }

    private byte[] dispatchAndAwaitReply(ProxySessionManager manager, UUID uuid, String server, byte[] payload) {
        CompletableFuture<byte[]> future = new CompletableFuture<>();
        manager.handleBackendBridgeMessage(uuid, server, payload, future::complete);
        try {
            return future.get(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new AssertionError("Timed out or failed awaiting async bridge reply", e);
        }
    }

    @Test
    void rejectsConfigRpcFromNonAuthServer() {
        TestHarness h = createHarness("", false, false);
        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:RogueUser".getBytes(StandardCharsets.UTF_8));
        h.manager().resolvePreLogin("RogueUser", uuid, "127.0.0.1", false, null, null).join();
        h.manager().prepareSessionOnLogin(uuid, "RogueUser", "127.0.0.1", false, false, false).join();

        byte[] req = h.codec().encodeConfigStateRequest(new BridgeConfigRpc.ConfigStateRequest(
                UUID.randomUUID(), uuid, "RogueUser", "127.0.0.1"
        ));
        List<byte[]> replies = new ArrayList<>();
        h.manager().handleBackendBridgeMessage(uuid, "survival", req, replies::add);
        assertTrue(replies.isEmpty(), "Non-auth backend servers must never trigger Config Dialog RPC");
    }

    @Test
    void stateRequestPausesLimboAndRegisterCompletesAndAutoSendsOnce() {
        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:MYVICE".getBytes(StandardCharsets.UTF_8));
        TestHarness main = createHarness("survival", false, true);
        PlatformPlayer player = mockPlayer(uuid, "MYVICE");
        main.manager().resolvePreLogin("MYVICE", uuid, "127.0.0.1", false, null, null).join();
        main.manager().prepareSessionOnLogin(uuid, "MYVICE", "127.0.0.1", false, false, false).join();
        main.manager().activateSessionOnPostLogin(player);

        byte[] stateReq = main.codec().encodeConfigStateRequest(new BridgeConfigRpc.ConfigStateRequest(
                UUID.randomUUID(), uuid, "MYVICE", "127.0.0.1"
        ));
        List<byte[]> replies = new ArrayList<>();
        main.manager().handleBackendBridgeMessage(uuid, "auth", stateReq, replies::add);
        assertEquals(1, replies.size());
        BridgeConfigRpc.ConfigStateResponse stateResp = main.codec().decode(replies.get(0)).configStateResponse();
        assertFalse(stateResp.authenticated());
        assertFalse(stateResp.registered());
        assertEquals("AUTO", stateResp.uiMode());
        assertEquals(120L, stateResp.dialogTimeoutSeconds());
        assertTrue(main.manager().getSession(uuid).orElseThrow().isInConfigDialog());
        assertTrue(main.cancelledTimerCalls().get() >= 1, "Entering config dialog must cancel Limbo timers");

        // Mismatching passwords return RETRY without authenticating
        replies.clear();
        byte[] badSubmit = main.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                UUID.randomUUID(), uuid, "MYVICE", "127.0.0.1", "REGISTER", "secretPass1", "otherPass2", null, true
        ));
        main.manager().handleBackendBridgeMessage(uuid, "auth", badSubmit, replies::add);
        BridgeConfigRpc.ConfigAuthResult retry = main.codec().decode(replies.get(0)).configAuthResult();
        assertEquals(BridgeConfigRpc.AuthStatus.RETRY, retry.status());
        assertTrue(main.manager().isUnauthenticated(uuid));

        // Valid register completes auth
        byte[] goodSubmit = main.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                UUID.randomUUID(), uuid, "MYVICE", "127.0.0.1", "REGISTER", "StrongPass123", "StrongPass123", null, false
        ));
        byte[] okBytes = dispatchAndAwaitReply(main.manager(), uuid, "auth", goodSubmit);
        BridgeConfigRpc.ConfigAuthResult ok = main.codec().decode(okBytes).configAuthResult();
        assertEquals(BridgeConfigRpc.AuthStatus.SUCCESS, ok.status());
        assertFalse(main.manager().isUnauthenticated(uuid));
        assertTrue(main.loggedEvents().contains(ActivityEventType.REGISTER));
        assertNotNull(main.store().get(uuid));

        // Landing on auth-lobby triggers auto-send once; landing on survival does not trigger again
        main.manager().onServerPostConnect(player);
        main.manager().onServerPostConnect(player);
        assertEquals(List.of("survival"), main.autoSendTargets());
    }

    @Test
    void loginLockoutAfterFiveFailuresAndDisconnectSkipsLogoutLog() {
        TestHarness h = createHarness("", false, false);
        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:LockedUser".getBytes(StandardCharsets.UTF_8));
        h.store().put(uuid, new AuthPlayer(
                uuid, "LockedUser", AccountType.CRACK, BCrypt.hashpw("CorrectPass1", BCrypt.gensalt(4)),
                true, null, null, new Timestamp(System.currentTimeMillis()), null, null
        ));
        PlatformPlayer player = mockPlayer(uuid, "LockedUser");
        h.manager().resolvePreLogin("LockedUser", uuid, "127.0.0.1", false, null, null).join();
        h.manager().prepareSessionOnLogin(uuid, "LockedUser", "127.0.0.1", false, false, false).join();
        h.manager().activateSessionOnPostLogin(player);

        for (int i = 1; i <= 4; i++) {
            byte[] wrong = h.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                    UUID.randomUUID(), uuid, "LockedUser", "127.0.0.1", "LOGIN", "WrongPass", null, null, false
            ));
            byte[] reply = dispatchAndAwaitReply(h.manager(), uuid, "lobby", wrong);
            assertEquals(BridgeConfigRpc.AuthStatus.RETRY, h.codec().decode(reply).configAuthResult().status());
        }

        // 5th failure locks username
        byte[] fifth = h.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                UUID.randomUUID(), uuid, "LockedUser", "127.0.0.1", "LOGIN", "WrongPass", null, null, false
        ));
        byte[] lockedReply = dispatchAndAwaitReply(h.manager(), uuid, "lobby", fifth);
        BridgeConfigRpc.ConfigAuthResult locked = h.codec().decode(lockedReply).configAuthResult();
        assertEquals(BridgeConfigRpc.AuthStatus.LOCKED, locked.status());
        assertTrue(locked.lockedSeconds() >= 10);
        assertTrue(h.loggedEvents().contains(ActivityEventType.LOGIN_LOCKOUT));

        // Unauthenticated disconnect must NOT write LOGOUT activity event
        h.manager().handleDisconnect(uuid, "127.0.0.1", "LockedUser");
        assertFalse(h.loggedEvents().contains(ActivityEventType.LOGOUT));
    }

    @Test
    void resetPasswordSucceedsAndThenAllowsLogin() {
        TestHarness h = createHarness("", true, false);
        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:ResetUser".getBytes(StandardCharsets.UTF_8));
        h.store().put(uuid, new AuthPlayer(
                uuid, "ResetUser", AccountType.CRACK, BCrypt.hashpw("OldPass123", BCrypt.gensalt(4)),
                true, null, null, new Timestamp(System.currentTimeMillis()), null, null
        ));
        PlatformPlayer player = mockPlayer(uuid, "ResetUser");
        h.manager().resolvePreLogin("ResetUser", uuid, "127.0.0.1", false, null, null).join();
        h.manager().prepareSessionOnLogin(uuid, "ResetUser", "127.0.0.1", false, false, false).join();
        h.manager().activateSessionOnPostLogin(player);

        byte[] resetReq = h.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                UUID.randomUUID(), uuid, "ResetUser", "127.0.0.1", "RESET_PASSWORD",
                "RESET123", "NewPass456", "NewPass456", false
        ));
        BridgeConfigRpc.ConfigAuthResult resetResult = h.codec().decode(
                dispatchAndAwaitReply(h.manager(), uuid, "auth", resetReq)
        ).configAuthResult();
        assertEquals(BridgeConfigRpc.AuthStatus.RESET_OK, resetResult.status());
        assertTrue(h.loggedEvents().contains(ActivityEventType.RESET_PASSWORD));
        assertTrue(h.manager().isUnauthenticated(uuid), "Reset must return to login prompt before joining");

        // Now login with NewPass456
        byte[] loginReq = h.codec().encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                UUID.randomUUID(), uuid, "ResetUser", "127.0.0.1", "LOGIN", "NewPass456", null, null, false
        ));
        BridgeConfigRpc.ConfigAuthResult loginResult = h.codec().decode(
                dispatchAndAwaitReply(h.manager(), uuid, "auth", loginReq)
        ).configAuthResult();
        assertEquals(BridgeConfigRpc.AuthStatus.SUCCESS, loginResult.status());
        assertFalse(h.manager().isUnauthenticated(uuid));
    }

    @Test
    void limboFallbackRestoresLimboTimersIfPlayerEntersPlayUnauthenticated() {
        TestHarness h = createHarness("", false, false);
        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:FallbackUser".getBytes(StandardCharsets.UTF_8));
        PlatformPlayer player = mockPlayer(uuid, "FallbackUser");
        h.manager().resolvePreLogin("FallbackUser", uuid, "127.0.0.1", false, null, null).join();
        h.manager().prepareSessionOnLogin(uuid, "FallbackUser", "127.0.0.1", false, false, false).join();
        h.manager().activateSessionOnPostLogin(player);
        int scheduledBefore = h.scheduledTimerCalls().get();

        byte[] req = h.codec().encodeConfigStateRequest(new BridgeConfigRpc.ConfigStateRequest(
                UUID.randomUUID(), uuid, "FallbackUser", "127.0.0.1"
        ));
        h.manager().handleBackendBridgeMessage(uuid, "auth", req, bytes -> {});
        assertTrue(h.manager().getSession(uuid).orElseThrow().isInConfigDialog());

        // Player falls back to Play phase without completing dialog (e.g. client < 1.21.6 or dialog error)
        h.manager().onServerPostConnect(player);
        assertFalse(h.manager().getSession(uuid).orElseThrow().isInConfigDialog());
        assertTrue(h.scheduledTimerCalls().get() > scheduledBefore, "Fallback to Play phase must restart Limbo timeout timer");
    }

    @Test
    void supportsFlatAuthUiModeAndDialogTimeoutKeysMatchingStandalone(@org.junit.jupiter.api.io.TempDir Path tempDir) throws Exception {
        Path cfgPath = tempDir.resolve("config.yml");
        java.nio.file.Files.writeString(cfgPath, """
                proxy:
                  auth-lobby:
                    enabled: true
                    shared-secret: "%s"
                  routing:
                    auth-servers:
                      - "lobby"
                settings:
                  cracked:
                    auth-ui-mode: LIMBO
                    dialog-timeout-seconds: 95
                    max-pending-config-global: 42
                    max-pending-config-per-ip: 3
                """.formatted(SECRET), StandardCharsets.UTF_8);

        net.mappleproject.mappleauth.common.platform.YamlPluginConfig yamlCfg =
                new net.mappleproject.mappleauth.common.platform.YamlPluginConfig(cfgPath);
        TestHarness h = createHarness("", false, false, yamlCfg);

        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:FlatCfgUser".getBytes(StandardCharsets.UTF_8));
        PlatformPlayer p = mockPlayer(uuid, "FlatCfgUser");
        h.manager().resolvePreLogin("FlatCfgUser", uuid, "127.0.0.1", false, null, null).join();
        h.manager().prepareSessionOnLogin(uuid, "FlatCfgUser", "127.0.0.1", false, false, false).join();
        h.manager().activateSessionOnPostLogin(p);

        byte[] req = h.codec().encodeConfigStateRequest(new BridgeConfigRpc.ConfigStateRequest(
                UUID.randomUUID(), uuid, "FlatCfgUser", "127.0.0.1"
        ));
        BridgeConfigRpc.ConfigStateResponse resp = h.codec().decode(
                dispatchAndAwaitReply(h.manager(), uuid, "lobby", req)
        ).configStateResponse();

        assertEquals("LIMBO", resp.uiMode());
        assertEquals(95L, resp.dialogTimeoutSeconds());
        assertEquals(42, resp.maxPendingGlobal());
        assertEquals(3, resp.maxPendingPerIp());
    }
}

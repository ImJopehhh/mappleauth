package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.bridge.NonceReplayCache;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class ProxySessionManagerTest {

    private static final String SPOOF_MSG = "Official {player} blocked";
    private static final String THROTTLE_MSG = "Throttled";

    @Test
    void lockedOfficialRequiresOnlineEncryptionWhenClientV3Spoofs() {
        UUID crackV3 = UUID.nameUUIDFromBytes("OfflinePlayer:Notch".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision crackBlocked = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                crackV3,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, crackBlocked.action());
        assertEquals("Official Notch blocked", crackBlocked.denyReason());

        UUID officialV4 = UUID.randomUUID();
        ProxySessionManager.PreLoginDecision officialAllowed = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                officialV4,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, officialAllowed.action());
        assertEquals(AccountType.OFFICIAL, officialAllowed.accountType());
    }

    @Test
    void lockedOfficialWithNullPreLoginUuidStillForcesMojangOnlineEncryption() {
        ProxySessionManager.PreLoginDecision decision = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                null,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, decision.action());
        assertEquals(AccountType.OFFICIAL, decision.accountType());
    }

    @Test
    void mojangOfficialProfileSplitsOnlineVsFlaggedCrackAndStrictSpoofKick() {
        UUID mojangUuid = UUID.randomUUID();
        MojangService.MojangLookupResult lookup = MojangService.MojangLookupResult.official(mojangUuid);

        ProxySessionManager.PreLoginDecision online = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", mojangUuid, false, lookup, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, online.action());
        assertEquals(AccountType.OFFICIAL, online.accountType());
        assertFalse(online.flaggedOfficial());

        UUID crackV3 = UUID.nameUUIDFromBytes("OfflinePlayer:Steve".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision flaggedCrack = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", crackV3, false, lookup, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, flaggedCrack.action());
        assertEquals(AccountType.CRACK, flaggedCrack.accountType());
        assertTrue(flaggedCrack.flaggedOfficial());

        ProxySessionManager.PreLoginDecision strictBlocked = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", crackV3, false, lookup, false, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, strictBlocked.action());
        assertEquals("Official Steve blocked", strictBlocked.denyReason());
    }

    @Test
    void mojangUnavailableNeverDowngradesV4ClaimToCrackAndRespectsAllowCracked() {
        UUID v4Uuid = UUID.randomUUID();
        MojangService.MojangLookupResult unavailable = MojangService.MojangLookupResult.unavailable();

        ProxySessionManager.PreLoginDecision v4Protected = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v4Uuid, false, unavailable, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, v4Protected.action());

        UUID v3Uuid = UUID.nameUUIDFromBytes("OfflinePlayer:Alex".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision v3Fallback = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v3Uuid, false, unavailable, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, v3Fallback.action());

        ProxySessionManager.PreLoginDecision v3DeniedWhenStrict = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v3Uuid, false, unavailable, false, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, v3DeniedWhenStrict.action());
        assertEquals(THROTTLE_MSG, v3DeniedWhenStrict.denyReason());
    }

    @Test
    void mojangNotFoundRoutesToOfflineCrack() {
        UUID v3Uuid = UUID.nameUUIDFromBytes("OfflinePlayer:CrackUser".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision crack = ProxySessionManager.evaluateJavaPreLoginDecision(
                "CrackUser",
                v3Uuid,
                false,
                MojangService.MojangLookupResult.notFound(),
                false,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, crack.action());
        assertEquals(AccountType.CRACK, crack.accountType());
        assertFalse(crack.flaggedOfficial());
    }

    @Test
    void debugLoggingTracesPreLoginLoginBridgeAuthAndDisconnectWithoutSecrets() {
        List<String> debugLogs = new ArrayList<>();
        String secret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        PluginConfig config = new PluginConfig() {
            @Override public void reload() {}
            @Override public boolean getBoolean(String path, boolean def) {
                return "settings.debug".equals(path) || "proxy.bridge.enabled".equals(path) || def;
            }
            @Override public int getInt(String path, int def) { return def; }
            @Override public long getLong(String path, long def) { return def; }
            @Override public String getString(String path, String def) {
                return "proxy.bridge.shared-secret".equals(path) ? secret : def;
            }
            @Override public List<String> getStringList(String path) { return List.of("auth"); }
        };
        PlatformAdapter platform = new PlatformAdapter() {
            private final Logger logger = Logger.getLogger("ProxySessionManagerDebugTest");
            @Override public Logger getLogger() { return logger; }
            @Override public Path getDataDirectory() { return Path.of("."); }
            @Override public PluginConfig getConfig() { return config; }
            @Override public PluginExecutors getExecutors() { return null; }
            @Override public boolean isProxy() { return true; }
            @Override public boolean isPluginEnabled(String pluginName) { return false; }
            @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
            @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
            @Override public Collection<PlatformPlayer> getOnlinePlayers() { return List.of(); }
            @Override public void runAsync(Runnable task) { task.run(); }
            @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) { return () -> {}; }
            @Override public void broadcastWithPermission(String permission, String miniMessage) {}
            @Override public void debug(String subPrefix, String message) {
                debugLogs.add("[" + subPrefix + "] " + message);
            }
        };

        BridgeCodec codec = new BridgeCodec(new HmacSigner(secret), new NonceReplayCache(30_000L, 1_000, System::currentTimeMillis));
        ProxyBridgeMessenger messenger = new ProxyBridgeMessenger() {
            @Override public void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload) {}
            @Override public void connectPlayer(UUID playerUuid, String serverName) {}
            @Override public void disconnectPlayer(UUID playerUuid, String miniMessageReason) {}
        };
        DatabaseManager db = new DatabaseManager(platform);
        AuthRepository authRepo = new AuthRepository(platform, db) {
            @Override
            public CompletableFuture<Optional<net.mappleproject.mappleauth.model.AuthPlayer>> findByUsername(String username) {
                return CompletableFuture.completedFuture(Optional.empty());
            }

            @Override
            public CompletableFuture<Void> saveOrUpdate(net.mappleproject.mappleauth.model.AuthPlayer player) {
                return CompletableFuture.completedFuture(null);
            }
        };
        MojangService mojangService = new MojangService(platform, null) {
            @Override
            public CompletableFuture<MojangLookupResult> lookupOfficialProfile(String username) {
                return CompletableFuture.completedFuture(MojangLookupResult.official(UUID.randomUUID()));
            }
        };
        FloodgateService floodgate = new FloodgateService(platform);
        ProxySessionManager manager = new ProxySessionManager(
                platform, authRepo, mojangService, floodgate, null, null, codec, messenger, false
        );

        UUID uuid = UUID.randomUUID();
        manager.resolvePreLogin("Notch", uuid, "127.0.0.1", false, null, null).join();
        manager.prepareSessionOnLogin(uuid, "Notch", "127.0.0.1", true, false, false).join();

        PlatformPlayer player = new PlatformPlayer() {
            @Override public UUID getUniqueId() { return uuid; }
            @Override public String getIp() { return "127.0.0.1"; }
            @Override public boolean isOnline() { return true; }
            @Override public void kickMiniMessage(String miniMessage) {}
            @Override public String getName() { return "Notch"; }
            @Override public boolean hasPermission(String permission) { return true; }
            @Override public void sendMiniMessage(String miniMessage) {}
        };
        manager.onServerPostConnect(player);
        manager.onAuthSuccess(player, "127.0.0.1", false);
        manager.handleDisconnect(uuid, "127.0.0.1", "Notch");

        assertTrue(debugLogs.stream().anyMatch(s -> s.startsWith("[PreLogin] ")), "Missing [PreLogin] debug log");
        assertTrue(debugLogs.stream().anyMatch(s -> s.startsWith("[Login] ")), "Missing [Login] debug log");
        assertTrue(debugLogs.stream().anyMatch(s -> s.startsWith("[Bridge] Sent AUTH_STATE")), "Missing [Bridge] AUTH_STATE debug log");
        assertTrue(debugLogs.stream().anyMatch(s -> s.startsWith("[Auth] ")), "Missing [Auth] debug log");
        assertTrue(debugLogs.stream().anyMatch(s -> s.startsWith("[Disconnect] ")), "Missing [Disconnect] debug log");
        assertFalse(debugLogs.stream().anyMatch(s -> s.contains(secret)), "Debug log must never expose shared secret");
    }
}

package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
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
import net.mappleproject.mappleauth.model.AuthPlayer;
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
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class ProxyTransferGuardTest {

    @Test
    void kicksAfterFiveUnauthorizedTransfersAndSuppressesLogSpam() {
        List<String> warnings = new ArrayList<>();
        Logger logger = Logger.getLogger("ProxyTransferGuardTest-" + UUID.randomUUID());
        logger.setUseParentHandlers(false);
        logger.addHandler(new Handler() {
            @Override public void publish(LogRecord record) {
                if (record.getLevel() == java.util.logging.Level.WARNING) {
                    warnings.add(record.getMessage());
                }
            }
            @Override public void flush() {}
            @Override public void close() {}
        });

        String secret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        PluginConfig config = new PluginConfig() {
            @Override public void reload() {}
            @Override public boolean getBoolean(String path, boolean def) {
                return "proxy.bridge.enabled".equals(path) ? true : ("settings.cracked.hide-inventory".equals(path) ? false : def);
            }
            @Override public int getInt(String path, int def) { return def; }
            @Override public long getLong(String path, long def) { return def; }
            @Override public String getString(String path, String def) {
                return "proxy.bridge.shared-secret".equals(path) ? secret : def;
            }
            @Override public List<String> getStringList(String path) {
                return "settings.cracked.allowed-commands".equals(path) ? List.of("/rules", "discord") : List.of("lobby");
            }
        };

        PlatformAdapter platform = new PlatformAdapter() {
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
            public CompletableFuture<Optional<AuthPlayer>> findByUuid(UUID uuid) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };
        MojangService mojang = new MojangService(platform, null);
        FloodgateService floodgate = new FloodgateService(platform);

        ProxySessionManager manager = new ProxySessionManager(
                platform, authRepo, mojang, floodgate, null, null, codec, messenger, false
        );

        assertTrue(manager.isAllowedLimboCommand("/rules"));
        assertTrue(manager.isAllowedLimboCommand("discord"));
        assertFalse(manager.isAllowedLimboCommand("/server survival"));

        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:CrackedTester".getBytes(StandardCharsets.UTF_8));
        List<String> kicks = new ArrayList<>();
        PlatformPlayer player = new PlatformPlayer() {
            @Override public UUID getUniqueId() { return uuid; }
            @Override public String getIp() { return "127.0.0.1"; }
            @Override public boolean isOnline() { return true; }
            @Override public void kickMiniMessage(String miniMessage) { kicks.add(miniMessage); }
            @Override public String getName() { return "CrackedTester"; }
            @Override public boolean hasPermission(String permission) { return false; }
            @Override public void sendMiniMessage(String miniMessage) {}
        };

        // Attempts 1..4 pull back without kicking; rapid identical repeats suppress duplicate warnings
        assertFalse(manager.recordUnauthorizedTransfer(player, "survival", "lobby"));
        assertFalse(manager.recordUnauthorizedTransfer(player, "survival", "lobby"));
        assertFalse(manager.recordUnauthorizedTransfer(player, "survival", "lobby"));
        assertFalse(manager.recordUnauthorizedTransfer(player, "survival", "lobby"));
        assertTrue(kicks.isEmpty());
        assertEquals(1, warnings.size(), "Rapid identical transfer burst must log only 1 anti-spam warning");
        assertTrue(warnings.get(0).contains("survival") && warnings.get(0).contains("lobby"));

        // 5th attempt kicks player from the network with an English security message
        assertTrue(manager.recordUnauthorizedTransfer(player, "survival", "lobby"));
        assertEquals(1, kicks.size());
        assertTrue(kicks.get(0).toLowerCase().contains("authentication") || kicks.get(0).toLowerCase().contains("transfer"));
        assertEquals(2, warnings.size(), "Kick event should log final enforcement warning");
    }

    @Test
    void bridgeAuthStateRoundTripsHideInventoryFlag() {
        String secret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        BridgeCodec codec = new BridgeCodec(new HmacSigner(secret), new NonceReplayCache(30_000L, 1_000, System::currentTimeMillis));
        BridgeAuthState state = new BridgeAuthState(
                UUID.randomUUID(), "CrackUser", AccountType.CRACK,
                false, true, false, false, null, null, "127.0.0.1", true
        );

        byte[] encoded = codec.encodeAuthState(state);
        BridgeCodec.DecodedBridgeMessage decoded = codec.decode(encoded);
        assertEquals(state, decoded.authState());
        assertTrue(decoded.authState().hideInventory());
    }
}

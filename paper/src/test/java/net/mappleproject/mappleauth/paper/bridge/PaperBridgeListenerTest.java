package net.mappleproject.mappleauth.paper.bridge;

import com.destroystokyo.paper.profile.PlayerProfile;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.connection.PlayerGameConnection;
import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConfigRpc;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.bridge.NonceReplayCache;
import net.mappleproject.mappleauth.model.AccountType;
import org.bukkit.entity.Player;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class PaperBridgeListenerTest {

    private static final String SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void dualDispatchForPlayConnectionDoesNotTriggerReplayRejection() {
        Logger logger = Logger.getLogger("PaperBridgeListenerTest-" + UUID.randomUUID());
        logger.setUseParentHandlers(false);
        List<String> warnings = new ArrayList<>();
        logger.addHandler(new Handler() {
            @Override public void publish(LogRecord record) { warnings.add(record.getMessage()); }
            @Override public void flush() {}
            @Override public void close() {}
        });

        List<UUID> endedHolds = new ArrayList<>();
        PaperBridgeListener listener = new PaperBridgeListener(
                logger,
                SECRET,
                30L,
                uuid -> null,
                endedHolds::add
        );

        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:MYVICE".getBytes(StandardCharsets.UTF_8));
        BridgeCodec proxyEncoder = new BridgeCodec(new HmacSigner(SECRET), new NonceReplayCache());
        byte[] frame = proxyEncoder.encodeAuthState(new BridgeAuthState(
                uuid, "MYVICE", AccountType.CRACK, false, true, false, false, null, null, "127.0.0.1", false
        ));

        Player player = (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getUniqueId" -> uuid;
                    case "getName" -> "MYVICE";
                    case "isOnline" -> false;
                    default -> null;
                }
        );
        PlayerGameConnection gameConnection = (PlayerGameConnection) Proxy.newProxyInstance(
                PlayerGameConnection.class.getClassLoader(),
                new Class<?>[]{PlayerGameConnection.class},
                (proxy, method, args) -> "getPlayer".equals(method.getName()) ? player : null
        );

        // Simulate Paper StandardMessenger.dispatchIncomingMessage(PlayerConnection, channel, bytes):
        // 1) invokes (String, PlayerConnection, byte[])
        // 2) invokes (String, Player, byte[])
        listener.onPluginMessageReceived(BridgeConstants.CHANNEL, gameConnection, frame);
        listener.onPluginMessageReceived(BridgeConstants.CHANNEL, player, frame);

        assertTrue(listener.isVerifiedConnection(uuid));
        assertEquals(List.of(uuid), endedHolds);
        assertFalse(
                warnings.stream().anyMatch(msg -> msg.contains("Replayed bridge packet")),
                "Dual StandardMessenger dispatch must never mark valid Play frames as replayed: " + warnings
        );
    }

    @Test
    void configurationConnectionProcessesConfigStateResponseOnce() throws Exception {
        Logger logger = Logger.getLogger("PaperBridgeConfigTest-" + UUID.randomUUID());
        logger.setUseParentHandlers(false);
        PaperBridgeListener listener = new PaperBridgeListener(logger, SECRET, 30L, uuid -> null, uuid -> {});

        UUID uuid = UUID.nameUUIDFromBytes("OfflinePlayer:CfgUser".getBytes(StandardCharsets.UTF_8));
        UUID reqId = UUID.randomUUID();

        PlayerProfile profile = (PlayerProfile) Proxy.newProxyInstance(
                PlayerProfile.class.getClassLoader(),
                new Class<?>[]{PlayerProfile.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getId" -> uuid;
                    case "getName" -> "CfgUser";
                    default -> null;
                }
        );
        PlayerConfigurationConnection cfgConn = (PlayerConfigurationConnection) Proxy.newProxyInstance(
                PlayerConfigurationConnection.class.getClassLoader(),
                new Class<?>[]{PlayerConfigurationConnection.class},
                (proxy, method, args) -> "getProfile".equals(method.getName()) ? profile : null
        );

        CompletableFuture<BridgeConfigRpc.ConfigStateResponse> future = listener.registerPendingStateForTest(reqId, uuid);
        BridgeCodec proxyEncoder = new BridgeCodec(new HmacSigner(SECRET), new NonceReplayCache());
        byte[] respBytes = proxyEncoder.encodeConfigStateResponse(new BridgeConfigRpc.ConfigStateResponse(
                reqId, uuid, false, true, false, "AUTO", 120L, 60, 2, 0L, ""
        ));

        listener.onPluginMessageReceived(BridgeConstants.CHANNEL, cfgConn, respBytes);
        BridgeConfigRpc.ConfigStateResponse decoded = future.get();
        assertNotNull(decoded);
        assertEquals(reqId, decoded.requestId());
        assertEquals("AUTO", decoded.uiMode());
    }

    public interface AddChannelCapableConfigConnection extends PlayerConfigurationConnection {
        boolean addChannel(String channel);
    }

    @Test
    void ensureConfigurationChannelRegisteredInvokesAddChannel() {
        java.util.Set<String> channels = new java.util.HashSet<>();
        AddChannelCapableConfigConnection conn = (AddChannelCapableConfigConnection) Proxy.newProxyInstance(
                AddChannelCapableConfigConnection.class.getClassLoader(),
                new Class<?>[]{AddChannelCapableConfigConnection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getListeningPluginChannels" -> java.util.Set.copyOf(channels);
                    case "addChannel" -> channels.add((String) args[0]);
                    default -> null;
                }
        );

        assertFalse(conn.getListeningPluginChannels().contains(BridgeConstants.CHANNEL));
        assertTrue(PaperBridgeListener.ensureConfigurationChannelRegistered(conn));
        assertTrue(conn.getListeningPluginChannels().contains(BridgeConstants.CHANNEL));
    }

    @Test
    void requestConfigStateFailsFastWhenChannelNotRegistered() {
        Logger logger = Logger.getLogger("PaperBridgeFastFailTest-" + UUID.randomUUID());
        logger.setUseParentHandlers(false);
        PaperBridgeListener listener = new PaperBridgeListener(logger, SECRET, 30L, uuid -> null, uuid -> {});

        PlayerConfigurationConnection conn = (PlayerConfigurationConnection) Proxy.newProxyInstance(
                PlayerConfigurationConnection.class.getClassLoader(),
                new Class<?>[]{PlayerConfigurationConnection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getListeningPluginChannels" -> java.util.Set.of();
                    default -> null;
                }
        );

        CompletableFuture<BridgeConfigRpc.ConfigStateResponse> future = listener.requestConfigState(
                conn, UUID.randomUUID(), "MYVICE", "127.0.0.1", 5000L
        );
        assertTrue(future.isCompletedExceptionally(), "Should fail fast without waiting 5s when channel is unregistered");
    }
}

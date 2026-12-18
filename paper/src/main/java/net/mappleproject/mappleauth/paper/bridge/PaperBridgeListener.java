package net.mappleproject.mappleauth.paper.bridge;

import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.connection.PlayerConnection;
import io.papermc.paper.connection.PlayerGameConnection;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConfigRpc;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.bridge.BridgeMessageType;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.bridge.NonceReplayCache;
import net.mappleproject.mappleauth.dialog.TosDialogPolicy;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.util.PaperAuthWelcomeUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.plugin.messaging.PluginMessageListener;
import org.jetbrains.annotations.NotNull;

import java.lang.reflect.Method;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Receives signed Proxy -> Paper state synchronization packets on {@code mappleauth:bridge}
 * and dispatches signed {@code TOS_ACCEPTED} notifications back to the Proxy.
 */
public class PaperBridgeListener implements PluginMessageListener {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final Logger logger;
    private final BridgeCodec codec;
    private final Function<UUID, Player> playerLookup;
    private final Consumer<UUID> endBridgeHoldCallback;
    private final Map<UUID, PendingBridgeState> pendingStates = new ConcurrentHashMap<>();
    private final Set<UUID> verifiedConnections = ConcurrentHashMap.newKeySet();
    private final Set<UUID> bedrockSessions = ConcurrentHashMap.newKeySet();
    private final Set<UUID> preJoinWelcomedPlayers = ConcurrentHashMap.newKeySet();
    private final Map<UUID, PendingConfigRpc> pendingConfigRpcs = new ConcurrentHashMap<>();

    private record PendingBridgeState(BridgeAuthState state, long receivedAtMillis) {
        boolean isExpired() {
            return (System.currentTimeMillis() - receivedAtMillis) > 30_000L;
        }
    }

    private record PendingConfigRpc(
            UUID playerUuid,
            CompletableFuture<BridgeConfigRpc.ConfigStateResponse> stateFuture,
            CompletableFuture<BridgeConfigRpc.ConfigAuthResult> authFuture
    ) {
    }

    public PaperBridgeListener(MappleAuth plugin, String sharedSecret, long maxClockSkewSeconds) {
        this(
                plugin,
                plugin.getLogger(),
                sharedSecret,
                maxClockSkewSeconds,
                Bukkit::getPlayer,
                uuid -> {
                    if (plugin.getLimboManager() != null) {
                        plugin.getLimboManager().endBridgeHold(uuid);
                    }
                }
        );
    }

    PaperBridgeListener(
            Logger logger,
            String sharedSecret,
            long maxClockSkewSeconds,
            Function<UUID, Player> playerLookup,
            Consumer<UUID> endBridgeHoldCallback
    ) {
        this(null, logger, sharedSecret, maxClockSkewSeconds, playerLookup, endBridgeHoldCallback);
    }

    private PaperBridgeListener(
            MappleAuth plugin,
            Logger logger,
            String sharedSecret,
            long maxClockSkewSeconds,
            Function<UUID, Player> playerLookup,
            Consumer<UUID> endBridgeHoldCallback
    ) {
        this.plugin = plugin;
        this.logger = logger;
        this.playerLookup = playerLookup;
        this.endBridgeHoldCallback = endBridgeHoldCallback;
        HmacSigner signer = new HmacSigner(sharedSecret);
        NonceReplayCache replayCache = new NonceReplayCache(Math.max(30_000L, maxClockSkewSeconds * 2_000L), 20_000, System::currentTimeMillis);
        this.codec = new BridgeCodec(signer, replayCache, Math.max(1_000L, maxClockSkewSeconds * 1_000L), System::currentTimeMillis);
    }

    static boolean shouldProcessConnectionMessage(PlayerConnection connection) {
        // Paper's StandardMessenger invokes (String, PlayerConnection, byte[]) AND then
        // (String, Player, byte[]) for PlayerGameConnection. Ignore PlayerGameConnection here
        // so Play-phase frames are decoded and nonce-checked exactly once.
        return connection != null && !(connection instanceof PlayerGameConnection);
    }

    /**
     * Registers {@code mappleauth:bridge} on Paper's {@code PlayerConfigurationConnection}
     * ({@code PluginMessageBridgeImpl#addChannel}) before {@code AsyncPlayerConnectionConfigureEvent} runs,
     * because Velocity does not transmit {@code minecraft:register} until transitioning to Play phase.
     */
    public static boolean ensureConfigurationChannelRegistered(PlayerConfigurationConnection conn) {
        if (conn == null) {
            return false;
        }
        Set<String> channels = conn.getListeningPluginChannels();
        if (channels != null && channels.contains(BridgeConstants.CHANNEL)) {
            return true;
        }
        try {
            Method addChannel = conn.getClass().getMethod("addChannel", String.class);
            Object result = addChannel.invoke(conn, BridgeConstants.CHANNEL);
            return !(result instanceof Boolean added) || added
                    || (conn.getListeningPluginChannels() != null && conn.getListeningPluginChannels().contains(BridgeConstants.CHANNEL));
        } catch (Throwable t) {
            return false;
        }
    }

    CompletableFuture<BridgeConfigRpc.ConfigStateResponse> registerPendingStateForTest(UUID requestId, UUID playerUuid) {
        CompletableFuture<BridgeConfigRpc.ConfigStateResponse> future = new CompletableFuture<>();
        pendingConfigRpcs.put(requestId, new PendingConfigRpc(playerUuid, future, null));
        return future;
    }

    @Override
    public void onPluginMessageReceived(@NotNull String channel, @NotNull Player carrierPlayer, byte[] message) {
        if (!BridgeConstants.CHANNEL.equals(channel)) {
            return;
        }
        handleInboundPacket(carrierPlayer.getName(), message);
    }

    @Override
    public void onPluginMessageReceived(@NotNull String channel, @NotNull PlayerConnection connection, byte[] message) {
        if (!BridgeConstants.CHANNEL.equals(channel) || !shouldProcessConnectionMessage(connection)) {
            return;
        }
        String sourceLabel = (connection instanceof PlayerConfigurationConnection cfg)
                ? cfg.getProfile().getName()
                : "ConfigConnection";
        handleInboundPacket(sourceLabel, message);
    }

    private void handleInboundPacket(String sourceLabel, byte[] message) {
        try {
            BridgeCodec.DecodedBridgeMessage decoded = codec.decode(message);
            if (decoded.type() == BridgeMessageType.CONFIG_STATE_RESPONSE && decoded.configStateResponse() != null) {
                handleConfigStateResponse(decoded.configStateResponse());
                return;
            }
            if (decoded.type() == BridgeMessageType.CONFIG_AUTH_RESULT && decoded.configAuthResult() != null) {
                handleConfigAuthResult(decoded.configAuthResult());
                return;
            }

            UUID targetUuid = decoded.targetUuid();
            if (targetUuid == null) {
                return;
            }

            switch (decoded.type()) {
                case AUTH_STATE -> handleAuthState(targetUuid, decoded.authState());
                case AUTH_UNLOCK -> handleAuthUnlock(targetUuid, decoded.detail());
                case HANDOFF_KICK -> handleHandoffKick(targetUuid, decoded.detail());
                case TOS_ACCEPTED -> {
                    if (plugin != null) {
                        plugin.debug("Bridge", "Ignored inbound TOS_ACCEPTED echo on Paper.");
                    }
                }
            }
        } catch (SecurityException se) {
            logger.warning("[Bridge Security] Rejected spoofed or expired bridge packet via " + sourceLabel + ": " + se.getMessage());
        } catch (Exception e) {
            logger.log(Level.SEVERE, "[Bridge] Error handling proxy bridge packet", e);
        }
    }

    private void handleConfigStateResponse(BridgeConfigRpc.ConfigStateResponse response) {
        PendingConfigRpc pending = pendingConfigRpcs.remove(response.requestId());
        if (pending != null && pending.stateFuture() != null && pending.playerUuid().equals(response.playerUuid())) {
            pending.stateFuture().complete(response);
        }
    }

    private void handleConfigAuthResult(BridgeConfigRpc.ConfigAuthResult result) {
        PendingConfigRpc pending = pendingConfigRpcs.remove(result.requestId());
        if (pending != null && pending.authFuture() != null && pending.playerUuid().equals(result.playerUuid())) {
            pending.authFuture().complete(result);
        }
    }

    public CompletableFuture<BridgeConfigRpc.ConfigStateResponse> requestConfigState(
            PlayerConfigurationConnection conn,
            UUID playerUuid,
            String username,
            String ip,
            long timeoutMillis
    ) {
        UUID requestId = UUID.randomUUID();
        CompletableFuture<BridgeConfigRpc.ConfigStateResponse> future = new CompletableFuture<BridgeConfigRpc.ConfigStateResponse>()
                .orTimeout(Math.max(500L, timeoutMillis), TimeUnit.MILLISECONDS);
        pendingConfigRpcs.put(requestId, new PendingConfigRpc(playerUuid, future, null));
        future.whenComplete((res, err) -> pendingConfigRpcs.remove(requestId));

        try {
            Set<String> listening = conn.getListeningPluginChannels();
            if (listening != null && !listening.contains(BridgeConstants.CHANNEL)) {
                throw new IllegalStateException("Configuration bridge channel '" + BridgeConstants.CHANNEL + "' is not registered on connection.");
            }
            byte[] payload = codec.encodeConfigStateRequest(
                    new BridgeConfigRpc.ConfigStateRequest(requestId, playerUuid, username, ip)
            );
            conn.sendPluginMessage(plugin, BridgeConstants.CHANNEL, payload);
        } catch (Throwable t) {
            pendingConfigRpcs.remove(requestId);
            future.completeExceptionally(t);
        }
        return future;
    }

    public CompletableFuture<BridgeConfigRpc.ConfigAuthResult> submitConfigAuth(
            PlayerConfigurationConnection conn,
            UUID playerUuid,
            String username,
            String ip,
            String action,
            String secretInput1,
            String secretInput2,
            String secretInput3,
            boolean flag,
            long timeoutMillis
    ) {
        UUID requestId = UUID.randomUUID();
        CompletableFuture<BridgeConfigRpc.ConfigAuthResult> future = new CompletableFuture<BridgeConfigRpc.ConfigAuthResult>()
                .orTimeout(Math.max(1000L, timeoutMillis), TimeUnit.MILLISECONDS);
        pendingConfigRpcs.put(requestId, new PendingConfigRpc(playerUuid, null, future));
        future.whenComplete((res, err) -> pendingConfigRpcs.remove(requestId));

        try {
            Set<String> listening = conn.getListeningPluginChannels();
            if (listening != null && !listening.contains(BridgeConstants.CHANNEL)) {
                throw new IllegalStateException("Configuration bridge channel '" + BridgeConstants.CHANNEL + "' is not registered on connection.");
            }
            byte[] payload = codec.encodeConfigAuthSubmit(new BridgeConfigRpc.ConfigAuthSubmit(
                    requestId, playerUuid, username, ip, action, secretInput1, secretInput2, secretInput3, flag
            ));
            conn.sendPluginMessage(plugin, BridgeConstants.CHANNEL, payload);
        } catch (Throwable t) {
            pendingConfigRpcs.remove(requestId);
            future.completeExceptionally(t);
        }
        return future;
    }

    public void markPreJoinAuthenticated(UUID uuid) {
        if (uuid == null) {
            return;
        }
        verifiedConnections.add(uuid);
        preJoinWelcomedPlayers.add(uuid);
        plugin.getLimboManager().endBridgeHold(uuid);
    }

    private void handleAuthState(UUID targetUuid, BridgeAuthState state) {
        if (state == null) {
            return;
        }
        verifiedConnections.add(targetUuid);
        if (state.sjbLinked() || state.accountType() == AccountType.BEDROCK) {
            bedrockSessions.add(targetUuid);
        } else {
            bedrockSessions.remove(targetUuid);
        }
        endBridgeHoldCallback.accept(targetUuid);
        Player target = playerLookup.apply(targetUuid);
        if (target != null && target.isOnline()) {
            applyAuthState(target, state);
        } else {
            pendingStates.put(targetUuid, new PendingBridgeState(state, System.currentTimeMillis()));
        }
    }

    public boolean consumePendingStateIfPresent(Player player) {
        UUID uuid = player.getUniqueId();
        PendingBridgeState pending = pendingStates.remove(uuid);
        if (pending != null && !pending.isExpired()) {
            verifiedConnections.add(uuid);
            applyAuthState(player, pending.state());
            return true;
        }
        return verifiedConnections.contains(uuid);
    }

    public boolean isVerifiedConnection(UUID uuid) {
        return verifiedConnections.contains(uuid);
    }

    public boolean isBedrockSession(UUID uuid) {
        return uuid != null && bedrockSessions.contains(uuid);
    }

    public void cleanupPlayer(UUID uuid) {
        verifiedConnections.remove(uuid);
        bedrockSessions.remove(uuid);
        preJoinWelcomedPlayers.remove(uuid);
        pendingStates.remove(uuid);
        if (uuid != null) {
            pendingConfigRpcs.entrySet().removeIf(entry -> uuid.equals(entry.getValue().playerUuid()));
        }
    }

    private void applyAuthState(Player player, BridgeAuthState state) {
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            if (state.authenticated()) {
                boolean skipWelcome = preJoinWelcomedPlayers.remove(player.getUniqueId());
                plugin.getLimboManager().releaseFromLimbo(player);
                net.mappleproject.mappleauth.limbo.AuthLimboManager.clearStaleLimboState(player);
                if (!skipWelcome) {
                    showAuthenticatedUi(player, state);
                    plugin.notifyAdminIfUpdateAvailable(player);
                }
            } else {
                boolean dialogEnabled = plugin.getConfig().getBoolean("settings.enable-tos-dialog", true);
                if (TosDialogPolicy.shouldShowTos(state.registered(), false, state.flaggedOfficial(), dialogEnabled)) {
                    plugin.getDialogRenderer().showTosWarningDialog(player);
                }
                plugin.getLimboManager().putInLimbo(player, state.registered(), state.hideInventory());
            }
        });
    }

    private void handleAuthUnlock(UUID targetUuid, String detail) {
        verifiedConnections.add(targetUuid);
        plugin.getLimboManager().endBridgeHold(targetUuid);
        Player target = Bukkit.getPlayer(targetUuid);
        if (target == null || !target.isOnline()) {
            return;
        }
        boolean registered = "REGISTER".equalsIgnoreCase(detail);
        SchedulerUtil.runEntity(plugin, target, () -> {
            plugin.getLimboManager().releaseFromLimbo(target);
            if (registered) {
                PaperAuthWelcomeUI.showCrackedRegisterWelcome(target);
            } else {
                PaperAuthWelcomeUI.showCrackedLoginWelcome(target);
            }
            plugin.notifyAdminIfUpdateAvailable(target);
        });
    }

    private void handleHandoffKick(UUID targetUuid, String miniMessageReason) {
        Player target = Bukkit.getPlayer(targetUuid);
        if (target == null || !target.isOnline()) {
            return;
        }
        String reason = (miniMessageReason != null && !miniMessageReason.isBlank())
                ? miniMessageReason
                : plugin.getServiceUnavailableMessage();
        SchedulerUtil.runEntity(plugin, target, () -> target.kick(MM.deserialize(reason)));
    }

    public void sendTosAccepted(Player player) {
        if (player == null || !player.isOnline()) {
            return;
        }
        byte[] payload = codec.encodeSimple(BridgeMessageType.TOS_ACCEPTED, player.getUniqueId());
        player.sendPluginMessage(plugin, BridgeConstants.CHANNEL, payload);
    }

    private void showAuthenticatedUi(Player player, BridgeAuthState state) {
        if (state.sjbLinked() && state.linkedJavaName() != null) {
            PaperAuthWelcomeUI.showLinkedBedrockWelcome(
                    player,
                    state.bedrockGamertag() != null ? state.bedrockGamertag() : player.getName(),
                    state.linkedJavaName()
            );
            return;
        }

        if (state.accountType() == AccountType.BEDROCK) {
            PaperAuthWelcomeUI.showBedrockWelcome(player);
        } else if (state.accountType() == AccountType.OFFICIAL) {
            PaperAuthWelcomeUI.showOfficialWelcome(player);
        } else {
            PaperAuthWelcomeUI.showCrackedAutoLoginWelcome(player);
        }
    }
}

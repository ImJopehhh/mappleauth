package net.mappleproject.mappleauth.paper.bridge;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.bridge.BridgeMessageType;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.bridge.NonceReplayCache;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.plugin.messaging.PluginMessageListener;
import org.jetbrains.annotations.NotNull;

import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

/**
 * Receives signed Proxy -> Paper state synchronization packets on {@code mappleauth:bridge}
 * and dispatches signed {@code TOS_ACCEPTED} notifications back to the Proxy.
 */
public class PaperBridgeListener implements PluginMessageListener {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final BridgeCodec codec;
    private final Map<UUID, PendingBridgeState> pendingStates = new ConcurrentHashMap<>();
    private final Set<UUID> verifiedConnections = ConcurrentHashMap.newKeySet();

    private record PendingBridgeState(BridgeAuthState state, long receivedAtMillis) {
        boolean isExpired() {
            return (System.currentTimeMillis() - receivedAtMillis) > 30_000L;
        }
    }

    public PaperBridgeListener(MappleAuth plugin, String sharedSecret, long maxClockSkewSeconds) {
        this.plugin = plugin;
        HmacSigner signer = new HmacSigner(sharedSecret);
        NonceReplayCache replayCache = new NonceReplayCache(Math.max(30_000L, maxClockSkewSeconds * 2_000L), 20_000, System::currentTimeMillis);
        this.codec = new BridgeCodec(signer, replayCache, Math.max(1_000L, maxClockSkewSeconds * 1_000L), System::currentTimeMillis);
    }

    @Override
    public void onPluginMessageReceived(@NotNull String channel, @NotNull Player carrierPlayer, byte[] message) {
        if (!BridgeConstants.CHANNEL.equals(channel)) {
            return;
        }

        try {
            BridgeCodec.DecodedBridgeMessage decoded = codec.decode(message);
            UUID targetUuid = decoded.targetUuid();
            if (targetUuid == null) {
                return;
            }

            switch (decoded.type()) {
                case AUTH_STATE -> handleAuthState(targetUuid, decoded.authState());
                case AUTH_UNLOCK -> handleAuthUnlock(targetUuid, decoded.detail());
                case HANDOFF_KICK -> handleHandoffKick(targetUuid, decoded.detail());
                case TOS_ACCEPTED -> plugin.debug("Bridge", "Ignored inbound TOS_ACCEPTED echo on Paper.");
            }
        } catch (SecurityException se) {
            plugin.getLogger().warning("[Bridge Security] Rejected spoofed or expired bridge packet via " + carrierPlayer.getName() + ": " + se.getMessage());
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "[Bridge] Error handling proxy bridge packet", e);
        }
    }

    private void handleAuthState(UUID targetUuid, BridgeAuthState state) {
        if (state == null) {
            return;
        }
        verifiedConnections.add(targetUuid);
        plugin.getLimboManager().endBridgeHold(targetUuid);
        Player target = Bukkit.getPlayer(targetUuid);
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

    public void cleanupPlayer(UUID uuid) {
        verifiedConnections.remove(uuid);
        pendingStates.remove(uuid);
    }

    private void applyAuthState(Player player, BridgeAuthState state) {
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            if (state.authenticated()) {
                plugin.getLimboManager().releaseFromLimbo(player);
                showAuthenticatedUi(player, state);
            } else {
                if (state.flaggedOfficial() && !state.registered()
                        && plugin.getConfig().getBoolean("settings.enable-tos-dialog", true)) {
                    plugin.getDialogRenderer().showTosWarningDialog(player);
                }
                plugin.getLimboManager().putInLimbo(player, state.registered());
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
            ChatUI.sendSuccess(target, registered
                    ? "Registration successful! Welcome to MappleAuth."
                    : "Login successful! Enjoy the game.");
            ChatUI.sendInfo(target, "Auto-login session is now active.");
            target.playSound(target.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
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
        Title.Times times = Title.Times.times(Duration.ofSeconds(1), Duration.ofSeconds(4), Duration.ofSeconds(1));
        if (state.sjbLinked() && state.linkedJavaName() != null) {
            Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH SJB</b></gradient>");
            Component sub = MM.deserialize("<gray>Linked to Java: <gold><b>" + state.linkedJavaName() + "</b></gold></gray>");
            player.showTitle(Title.title(title, sub, times));
            player.playSound(player.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

            ChatUI.sendHeader(player, "MAPPLEAUTH", "SYNCHRONIZED IDENTITY");
            ChatUI.sendItem(player, "Bedrock Gamertag", "<green>" + (state.bedrockGamertag() != null ? state.bedrockGamertag() : player.getName()) + "</green>");
            ChatUI.sendItem(player, "Linked Java Profile", "<yellow><b>" + state.linkedJavaName() + "</b></yellow>");
            ChatUI.sendItem(player, "Java UUID", "<gray>" + player.getUniqueId() + "</gray>");
            ChatUI.sendItem(player, "Platform Guard", "<white>Verified Proxy Floodgate Client</white>");
            ChatUI.sendFooter(player);
            return;
        }

        if (state.accountType() == AccountType.BEDROCK) {
            Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient>");
            Component sub = MM.deserialize("<gray>Status: <green><b>BEDROCK (Xbox Live Verified)</b></green></gray>");
            player.showTitle(Title.title(title, sub, times));
            player.playSound(player.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

            ChatUI.sendHeader(player, "MAPPLEAUTH", "AUTHENTICATION SUCCESSFUL");
            ChatUI.sendItem(player, "Account Type", "<green><b>BEDROCK EDITION</b></green>");
            ChatUI.sendItem(player, "Authentication", "<white>Xbox Live (Auto-Login)</white>");
            ChatUI.sendFooter(player);
        } else if (state.accountType() == AccountType.OFFICIAL) {
            Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>AUTHENTICATED</b></gradient>");
            Component sub = MM.deserialize("<gray>Status: <gold><b>OFFICIAL (Mojang Verified)</b></gold></gray>");
            player.showTitle(Title.title(title, sub, times));
            player.playSound(player.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

            ChatUI.sendHeader(player, "MAPPLEAUTH", "OFFICIAL AUTHENTICATION");
            ChatUI.sendItem(player, "Account Type", "<gold><b>OFFICIAL (Microsoft Account)</b></gold>");
            ChatUI.sendItem(player, "Authentication", "<green>Verified by Mojang / Microsoft</green>");
            ChatUI.sendItem(player, "UUID", "<yellow>" + player.getUniqueId() + "</yellow>");
            ChatUI.sendFooter(player);
        } else {
            Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>AUTO-LOGIN</b></gradient>");
            Component sub = MM.deserialize("<gray>Status: <green><b>Session Active</b></green></gray>");
            player.showTitle(Title.title(title, sub, times));
            player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);

            ChatUI.sendHeader(player, "MAPPLEAUTH", "AUTO-LOGIN SESSION");
            ChatUI.sendItem(player, "Status", "<green>Automatic Login Successful</green>");
            ChatUI.sendItem(player, "Session", "<green>Active</green>");
            ChatUI.sendItem(player, "Security", "<gray>Type <yellow><b>/logout</b></yellow> to end your session when finished playing.</gray>");
            ChatUI.sendFooter(player);
        }
    }
}

package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.PacketType;
import com.comphenix.protocol.events.ListenerPriority;
import com.comphenix.protocol.events.PacketAdapter;
import com.comphenix.protocol.events.PacketContainer;
import com.comphenix.protocol.events.PacketEvent;
import com.comphenix.protocol.reflect.StructureModifier;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.AccountType;
import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
import java.util.UUID;
import java.util.logging.Level;

/**
 * Sets {@code ClientboundLoginPacket.onlineMode = true} on outgoing Play LOGIN packets
 * when configured so Minecraft's client renders Tab List head icons on {@code online-mode=false} servers.
 */
public class TabHeadPacketListener extends PacketAdapter {

    private static final int ONLINE_MODE_BOOLEAN_INDEX = 4;
    private static final int EXPECTED_MIN_BOOLEANS = 6;

    private final MappleAuth plugin;

    public TabHeadPacketListener(MappleAuth plugin) {
        super(plugin, ListenerPriority.NORMAL, PacketType.Play.Server.LOGIN);
        this.plugin = plugin;
    }

    @Override
    public void onPacketSending(PacketEvent event) {
        if (event.isCancelled()) {
            return;
        }

        TabHeadsMode mode = TabHeadsMode.fromConfig(
                plugin.getConfig().getString("settings.tab-heads-mode", "OFFICIAL_ONLY")
        );
        if (mode == TabHeadsMode.DISABLED) {
            return;
        }

        Player player = event.getPlayer();
        if (player == null) {
            return;
        }

        UUID uuid = player.getUniqueId();
        AccountType sessionAccountType = resolveSessionAccountType(player);
        boolean isBedrock = isBedrockPlayer(uuid);

        if (!mode.shouldEnableOnlineMode(sessionAccountType, uuid, isBedrock)) {
            return;
        }

        PacketContainer packet = event.getPacket();
        Object handle = packet.getHandle();
        if (handle != null && handle.getClass().isRecord()) {
            try {
                Object updatedHandle = LoginPacketRecordUpdater.enableOnlineModeOnRecord(handle);
                if (updatedHandle != null) {
                    event.setPacket(PacketContainer.fromPacket(updatedHandle));
                    plugin.debug("Set ClientboundLoginPacket.onlineMode=true for " + player.getName() + " (" + mode + ")");
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed rewriting ClientboundLoginPacket.onlineMode for " + player.getName(), e);
            }
            return;
        }

        StructureModifier<Boolean> booleans = packet.getBooleans();
        if (booleans.size() >= EXPECTED_MIN_BOOLEANS && Boolean.FALSE.equals(booleans.readSafely(ONLINE_MODE_BOOLEAN_INDEX))) {
            booleans.writeSafely(ONLINE_MODE_BOOLEAN_INDEX, Boolean.TRUE);
            plugin.debug("Set ClientboundLoginPacket.onlineMode=true for " + player.getName() + " (" + mode + ")");
        }
    }

    private AccountType resolveSessionAccountType(Player player) {
        ProtocolAuthHook hook = plugin.getProtocolListener();
        if (hook == null) {
            return null;
        }
        InetSocketAddress address = player.getAddress();
        if (address == null) {
            return null;
        }
        LoginSession session = hook.getSession(address);
        return session != null ? session.getAccountType() : null;
    }

    private boolean isBedrockPlayer(UUID uuid) {
        if (uuid == null || plugin.getFloodgateService() == null || !plugin.getFloodgateService().isFloodgateInstalled()) {
            return false;
        }
        return plugin.getFloodgateService().isBedrockPlayer(uuid)
                || plugin.getFloodgateService().isFloodgateId(uuid)
                || (plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().hasPendingSession(uuid));
    }
}

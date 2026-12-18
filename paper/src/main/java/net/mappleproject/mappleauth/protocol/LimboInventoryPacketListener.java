package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.PacketType;
import com.comphenix.protocol.events.ListenerPriority;
import com.comphenix.protocol.events.PacketAdapter;
import com.comphenix.protocol.events.PacketContainer;
import com.comphenix.protocol.events.PacketEvent;
import com.comphenix.protocol.wrappers.BlockPosition;
import com.comphenix.protocol.wrappers.EnumWrappers;
import com.comphenix.protocol.wrappers.MovingObjectPositionBlock;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Material;
import org.bukkit.World;
import org.bukkit.block.Block;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;

import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.logging.Level;

/**
 * Packet-level Limbo protection active on Standalone Paper and on Proxy-Bridge Paper backends
 * when ProtocolLib is installed:
 * <ul>
 *     <li>Suppresses outgoing player inventory packets ({@code WINDOW_ITEMS}, {@code SET_SLOT}) when
 *     {@code hide-inventory} is active for an unauthenticated player, keeping server inventory intact.</li>
 *     <li>Blocks incoming interaction packets ({@code USE_ENTITY}, {@code USE_ITEM}, {@code BLOCK_PLACE},
 *     {@code WINDOW_CLICK}, {@code BLOCK_DIG}) while unauthenticated or pending ToS, preventing
 *     Freecam and packet-NPC selector exploits.</li>
 * </ul>
 */
public class LimboInventoryPacketListener extends PacketAdapter {

    private final MappleAuth plugin;

    public LimboInventoryPacketListener(MappleAuth plugin) {
        super(
                plugin,
                ListenerPriority.LOWEST,
                PacketType.Play.Server.WINDOW_ITEMS,
                PacketType.Play.Server.SET_SLOT,
                PacketType.Play.Client.USE_ENTITY,
                PacketType.Play.Client.USE_ITEM,
                PacketType.Play.Client.USE_ITEM_ON,
                PacketType.Play.Client.WINDOW_CLICK,
                PacketType.Play.Client.BLOCK_DIG
        );
        this.plugin = plugin;
        // Ensure record-updater helper is loaded at registration rather than lazily on Netty send.
        ContainerPacketRecordUpdater.class.getName();
    }

    @Override
    public void onPacketReceiving(PacketEvent event) {
        if (event.isCancelled()) {
            return;
        }
        Player player = event.getPlayer();
        if (player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        boolean inLimbo = plugin.getLimboManager() != null && plugin.getLimboManager().isUnauthenticated(uuid);
        boolean pendingTos = plugin.getDialogRenderer() != null && plugin.getDialogRenderer().isPendingTos(uuid);
        if (inLimbo || pendingTos) {
            event.setCancelled(true);
            handleCancelledClientInteraction(player, event);
        }
    }

    private void handleCancelledClientInteraction(Player player, PacketEvent event) {
        PacketType type = event.getPacketType();
        if (type == PacketType.Play.Client.BLOCK_DIG) {
            BlockPosition pos = event.getPacket().getBlockPositionModifier().readSafely(0);
            scheduleBlockAndInventoryResync(player, pos, null, true);
        } else if (type == PacketType.Play.Client.USE_ITEM_ON) {
            MovingObjectPositionBlock hit = event.getPacket().getMovingBlockPositions().readSafely(0);
            BlockPosition pos = hit != null ? hit.getBlockPosition() : event.getPacket().getBlockPositionModifier().readSafely(0);
            EnumWrappers.Direction dir = hit != null ? hit.getDirection() : null;
            scheduleBlockAndInventoryResync(player, pos, dir, true);
        } else if (type == PacketType.Play.Client.USE_ITEM || type == PacketType.Play.Client.WINDOW_CLICK) {
            scheduleBlockAndInventoryResync(player, null, null, true);
        }
    }

    private void scheduleBlockAndInventoryResync(
            Player player,
            BlockPosition pos,
            EnumWrappers.Direction direction,
            boolean resyncInventory
    ) {
        SchedulerUtil.runEntity(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            if (pos != null) {
                World world = player.getWorld();
                if (world != null) {
                    resyncBlockAt(player, world, pos.getX(), pos.getY(), pos.getZ());
                    if (direction != null) {
                        int[] offset = directionOffset(direction);
                        resyncBlockAt(player, world, pos.getX() + offset[0], pos.getY() + offset[1], pos.getZ() + offset[2]);
                    }
                }
            }
            if (resyncInventory) {
                player.updateInventory();
            }
        });
    }

    private static void resyncBlockAt(Player player, World world, int x, int y, int z) {
        if (y < world.getMinHeight() || y >= world.getMaxHeight()) {
            return;
        }
        Block block = world.getBlockAt(x, y, z);
        player.sendBlockChange(block.getLocation(), block.getBlockData());
    }

    static int[] directionOffset(EnumWrappers.Direction direction) {
        if (direction == null) {
            return new int[]{0, 0, 0};
        }
        return switch (direction) {
            case DOWN -> new int[]{0, -1, 0};
            case UP -> new int[]{0, 1, 0};
            case NORTH -> new int[]{0, 0, -1};
            case SOUTH -> new int[]{0, 0, 1};
            case WEST -> new int[]{-1, 0, 0};
            case EAST -> new int[]{1, 0, 0};
        };
    }

    @Override
    public void onPacketSending(PacketEvent event) {
        if (event.isCancelled()) {
            return;
        }
        Player player = event.getPlayer();
        AuthLimboManager limbo = plugin.getLimboManager();
        if (player == null || limbo == null || !limbo.shouldHideInventory(player.getUniqueId())) {
            return;
        }

        PacketContainer packet = event.getPacket();
        Integer containerId = packet.getIntegers().readSafely(0);
        if (containerId == null || containerId != 0) {
            return;
        }

        PacketType type = event.getPacketType();
        if (type == PacketType.Play.Server.WINDOW_ITEMS) {
            hideWindowItemsPacket(event, packet);
        } else if (type == PacketType.Play.Server.SET_SLOT) {
            packet.getItemModifier().writeSafely(0, new ItemStack(Material.AIR));
        }
    }

    private void hideWindowItemsPacket(PacketEvent event, PacketContainer packet) {
        Object handle = packet.getHandle();
        if (handle != null && handle.getClass().isRecord()) {
            try {
                Object clearedRecord = ContainerPacketRecordUpdater.clearPlayerContainerRecord(handle);
                if (clearedRecord != null) {
                    event.setPacket(PacketContainer.fromPacket(clearedRecord));
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed hiding Limbo inventory packet", e);
            }
            return;
        }

        List<ItemStack> existing = packet.getItemListModifier().readSafely(0);
        if (existing != null) {
            packet.getItemListModifier().writeSafely(0, Collections.nCopies(existing.size(), new ItemStack(Material.AIR)));
        }
        packet.getItemModifier().writeSafely(0, new ItemStack(Material.AIR));
    }

    public void sendEmptyInventory(Player player) {
        if (player != null && player.isOnline()) {
            player.updateInventory();
        }
    }
}

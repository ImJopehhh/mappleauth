package net.mappleproject.mappleauth.limbo;

import io.papermc.paper.event.player.AsyncChatEvent;
import io.papermc.paper.event.player.AsyncPlayerSpawnLocationEvent;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.block.Block;
import org.bukkit.block.BlockFace;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.Action;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.*;

import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class AuthLimboListener implements Listener {

    private static final Set<String> ALLOWED_COMMANDS = Set.of(
        "login", "l", "register", "reg", "resetpassword", "resetpw", "mappleauth", "mauth", "help"
    );

    public static boolean isAllowedLimboCommand(String rawMessage) {
        return isAllowedLimboCommand(rawMessage, List.of());
    }

    public static boolean isAllowedLimboCommand(String rawMessage, Collection<String> extraAllowedCommands) {
        if (rawMessage == null || rawMessage.isBlank()) {
            return false;
        }
        String firstToken = rawMessage.trim().toLowerCase(Locale.ROOT).split("\\s+")[0];
        if (!firstToken.startsWith("/")) {
            return false;
        }
        String cmd = firstToken.substring(1);
        int colonIdx = cmd.indexOf(':');
        if (colonIdx >= 0) {
            String namespace = cmd.substring(0, colonIdx);
            String subCmd = cmd.substring(colonIdx + 1);
            if ("minecraft".equals(namespace)) {
                return "help".equals(subCmd);
            }
            if ("mappleauth".equals(namespace)) {
                return ALLOWED_COMMANDS.contains(subCmd);
            }
            return isExtraAllowed(cmd, extraAllowedCommands);
        }
        return ALLOWED_COMMANDS.contains(cmd) || isExtraAllowed(cmd, extraAllowedCommands);
    }

    private static boolean isExtraAllowed(String normalizedCommand, Collection<String> extraAllowedCommands) {
        if (extraAllowedCommands == null || extraAllowedCommands.isEmpty()) {
            return false;
        }
        for (String raw : extraAllowedCommands) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String candidate = raw.trim().toLowerCase(Locale.ROOT);
            if (candidate.startsWith("/")) {
                candidate = candidate.substring(1).trim();
            }
            if (!candidate.isEmpty() && candidate.equals(normalizedCommand)) {
                return true;
            }
        }
        return false;
    }

    private final MappleAuth plugin;
    private final AuthLimboManager limboManager;

    public AuthLimboListener(MappleAuth plugin, AuthLimboManager limboManager) {
        this.plugin = plugin;
        this.limboManager = limboManager;
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onAsyncSpawnLocation(AsyncPlayerSpawnLocationEvent event) {
        if (plugin == null || plugin.isDatabaseLockdown() || plugin.isProxyGuardOnlyMode()) {
            return;
        }
        PluginConfig cfg = plugin.getPlatformAdapter() != null ? plugin.getPlatformAdapter().getConfig() : null;
        boolean bridgeMode = plugin.isProxyBridgeMode();
        if (JoinSpawnPolicy.resolveScope(cfg, bridgeMode) != JoinSpawnPolicy.JoinSpawnScope.ALL) {
            return;
        }
        World currentWorld = event.getSpawnLocation() != null ? event.getSpawnLocation().getWorld() : null;
        Location targetSpawn = JoinSpawnPolicy.resolveTargetLocation(cfg, bridgeMode, currentWorld);
        if (targetSpawn != null) {
            event.setSpawnLocation(targetSpawn);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerMove(PlayerMoveEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            if (event.hasChangedPosition()) {
                event.setTo(event.getFrom().setDirection(event.getTo().getDirection()));
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onToggleFlight(PlayerToggleFlightEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerKick(PlayerKickEvent event) {
        if (event.getCause() == PlayerKickEvent.Cause.FLYING_PLAYER
                && limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBlockBreak(BlockBreakEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            event.setCancelled(true);
            Block block = event.getBlock();
            player.sendBlockChange(block.getLocation(), block.getBlockData());
            scheduleDelayedBlockResync(player, block, null);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBlockPlace(BlockPlaceEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            event.setCancelled(true);
            Block placed = event.getBlockPlaced();
            player.sendBlockChange(
                    placed.getLocation(),
                    event.getBlockReplacedState().getBlockData()
            );
            player.updateInventory();
            scheduleDelayedBlockResync(player, placed, null);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            event.setCancelled(true);
            Block clicked = event.getClickedBlock();
            BlockFace face = event.getBlockFace();
            if (clicked != null) {
                player.sendBlockChange(clicked.getLocation(), clicked.getBlockData());
                Block adjacent = face != null ? clicked.getRelative(face) : null;
                if (adjacent != null && adjacent.getLocation() != null && adjacent.getBlockData() != null) {
                    player.sendBlockChange(adjacent.getLocation(), adjacent.getBlockData());
                }
                scheduleDelayedBlockResync(player, clicked, adjacent);
            }
            if (event.getAction() == Action.RIGHT_CLICK_BLOCK || event.getAction() == Action.RIGHT_CLICK_AIR) {
                player.updateInventory();
            }
        }
    }

    private void scheduleDelayedBlockResync(Player player, Block primary, Block secondary) {
        if (plugin == null) {
            return;
        }
        SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (!player.isOnline()) {
                return;
            }
            if (primary != null) {
                player.sendBlockChange(primary.getLocation(), primary.getBlockData());
            }
            if (secondary != null) {
                player.sendBlockChange(secondary.getLocation(), secondary.getBlockData());
            }
        }, 1L);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteractEntity(PlayerInteractEntityEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteractAtEntity(PlayerInteractAtEntityEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onArmorStandManipulate(PlayerArmorStandManipulateEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryClick(InventoryClickEvent event) {
        if (event.getWhoClicked() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryDrag(InventoryDragEvent event) {
        if (event.getWhoClicked() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onSwapHandItems(PlayerSwapHandItemsEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            event.setCancelled(true);
            player.updateInventory();
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPortal(PlayerPortalEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDropItem(PlayerDropItemEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            event.setCancelled(true);
            player.updateInventory();
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPickupItem(EntityPickupItemEvent event) {
        if (event.getEntity() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamage(EntityDamageEvent event) {
        if (event.getEntity() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageByEntity(EntityDamageByEntityEvent event) {
        if (event.getDamager() instanceof Player damager) {
            if (limboManager.isUnauthenticated(damager.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncChatEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
            PaperChatUI.sendError(event.getPlayer(), "You must log in before you can chat!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            if (!isAllowedLimboCommand(event.getMessage(), plugin.getConfig().getStringList("settings.cracked.allowed-commands"))) {
                event.setCancelled(true);
                PaperChatUI.sendError(player, "You must log in before using this command!");
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        limboManager.cleanup(event.getPlayer());
    }
}

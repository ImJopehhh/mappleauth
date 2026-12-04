package net.mappleproject.mappleauth.limbo;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.util.PaperChatUI;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.*;

import java.util.Set;

public class AuthLimboListener implements Listener {

    private static final Set<String> ALLOWED_COMMANDS = Set.of(
        "login", "l", "register", "reg", "mappleauth", "mauth", "help"
    );

    public static boolean isAllowedLimboCommand(String rawMessage) {
        if (rawMessage == null || rawMessage.isBlank()) {
            return false;
        }
        String firstToken = rawMessage.trim().toLowerCase().split(" ")[0];
        if (!firstToken.startsWith("/")) {
            return false;
        }
        String cmd = firstToken.substring(1);
        int colonIdx = cmd.indexOf(':');
        if (colonIdx >= 0) {
            String namespace = cmd.substring(0, colonIdx);
            if (!namespace.equals("mappleauth") && !namespace.equals("minecraft")) {
                return false;
            }
            cmd = cmd.substring(colonIdx + 1);
            if (namespace.equals("minecraft") && !cmd.equals("help")) {
                return false;
            }
        }
        return ALLOWED_COMMANDS.contains(cmd);
    }

    private final MappleAuth plugin;
    private final AuthLimboManager limboManager;

    public AuthLimboListener(MappleAuth plugin, AuthLimboManager limboManager) {
        this.plugin = plugin;
        this.limboManager = limboManager;
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerMove(PlayerMoveEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            if (event.hasChangedBlock()) {
                event.setTo(event.getFrom().setDirection(event.getTo().getDirection()));
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBlockBreak(BlockBreakEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBlockPlace(BlockPlaceEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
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
    public void onInventoryOpen(InventoryOpenEvent event) {
        if (event.getPlayer() instanceof Player player) {
            if (limboManager.isUnauthenticated(player.getUniqueId())) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDropItem(PlayerDropItemEvent event) {
        if (limboManager.isUnauthenticated(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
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
            if (!isAllowedLimboCommand(event.getMessage())) {
                event.setCancelled(true);
                PaperChatUI.sendError(player, "You must log in before using this command!");
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        limboManager.cleanup(event.getPlayer().getUniqueId());
    }
}

package net.mapple.auth.limbo;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.util.ChatUI;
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
        "/login", "/l", "/register", "/reg", "/mappleauth", "/mauth", "/help"
    );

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
            ChatUI.sendError(event.getPlayer(), "Kamu harus login terlebih dahulu sebelum dapat mengetik di chat!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommand(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        if (limboManager.isUnauthenticated(player.getUniqueId())) {
            String message = event.getMessage().trim().toLowerCase();
            String commandName = message.split(" ")[0];
            if (!ALLOWED_COMMANDS.contains(commandName)) {
                event.setCancelled(true);
                ChatUI.sendError(player, "Kamu harus login terlebih dahulu sebelum dapat menggunakan perintah ini!");
            }
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        limboManager.cleanup(event.getPlayer().getUniqueId());
    }
}

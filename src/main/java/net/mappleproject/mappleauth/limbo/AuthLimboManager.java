package net.mappleproject.mappleauth.limbo;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.util.ChatUI;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;
import org.bukkit.scheduler.BukkitTask;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class AuthLimboManager {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final Set<UUID> unauthenticatedPlayers = ConcurrentHashMap.newKeySet();
    private final Map<UUID, BukkitTask> timeoutTasks = new ConcurrentHashMap<>();
    private final Map<UUID, BukkitTask> reminderTasks = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> failedAttempts = new ConcurrentHashMap<>();
    private final Map<String, Long> ipLockouts = new ConcurrentHashMap<>();

    public AuthLimboManager(MappleAuth plugin) {
        this.plugin = plugin;
    }

    public boolean isUnauthenticated(UUID uuid) {
        return unauthenticatedPlayers.contains(uuid);
    }

    public boolean isIpLocked(String ip) {
        if (ip == null) return false;
        Long lockedUntil = ipLockouts.get(ip);
        if (lockedUntil == null) return false;
        if (System.currentTimeMillis() > lockedUntil) {
            ipLockouts.remove(ip);
            return false;
        }
        return true;
    }

    public long getRemainingLockoutSeconds(String ip) {
        Long lockedUntil = ipLockouts.get(ip);
        if (lockedUntil == null) return 0;
        long diff = lockedUntil - System.currentTimeMillis();
        return Math.max(0, diff / 1000);
    }

    public void putInLimbo(Player player, boolean isRegistered) {
        UUID uuid = player.getUniqueId();
        unauthenticatedPlayers.add(uuid);

        // Beri efek Blindness dan Slowness
        player.addPotionEffect(new PotionEffect(PotionEffectType.BLINDNESS, PotionEffect.INFINITE_DURATION, 0, false, false));
        player.addPotionEffect(new PotionEffect(PotionEffectType.SLOWNESS, PotionEffect.INFINITE_DURATION, 5, false, false));

        // Initial limbo message
        if (isRegistered) {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "ACCOUNT AUTHENTICATION");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK (Registered)</yellow>");
            ChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/login <password></b></yellow> to play.</white>");
            ChatUI.sendFooter(player);
        } else {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "NEW REGISTRATION");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK (New Player)</yellow>");
            ChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/register <password> <confirmPassword></b></yellow> to register.</white>");
            ChatUI.sendFooter(player);
        }

        // Timeout 60s timer (auto-kick)
        int timeoutSec = plugin.getConfig().getInt("settings.cracked.timeout-seconds", 60);
        BukkitTask timeoutTask = plugin.getServer().getScheduler().runTaskLater(plugin, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                String kickMsg = plugin.getConfig().getString("messages.timeout-kick",
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<gray>Authentication timed out (" + timeoutSec + " seconds).</gray><newline>" +
                    "<white>Please reconnect and log in promptly.</white>");
                player.kick(MM.deserialize(kickMsg));
            }
        }, timeoutSec * 20L);
        timeoutTasks.put(uuid, timeoutTask);

        // Reminder timer repeating every 10s
        BukkitTask reminderTask = plugin.getServer().getScheduler().runTaskTimer(plugin, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                if (isRegistered) {
                    ChatUI.sendWarning(player, "Please log in using: <yellow><b>/login <password></b></yellow>");
                } else {
                    ChatUI.sendWarning(player, "Please register using: <yellow><b>/register <password> <confirmPassword></b></yellow>");
                }
                player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 0.8f, 1.0f);
            }
        }, 200L, 200L);
        reminderTasks.put(uuid, reminderTask);
    }

    public void releaseFromLimbo(Player player) {
        UUID uuid = player.getUniqueId();
        unauthenticatedPlayers.remove(uuid);
        failedAttempts.remove(uuid);

        BukkitTask tTask = timeoutTasks.remove(uuid);
        if (tTask != null) tTask.cancel();

        BukkitTask rTask = reminderTasks.remove(uuid);
        if (rTask != null) rTask.cancel();

        player.removePotionEffect(PotionEffectType.BLINDNESS);
        player.removePotionEffect(PotionEffectType.SLOWNESS);
    }

    public int recordFailedAttempt(Player player, String ip) {
        UUID uuid = player.getUniqueId();
        int attempts = failedAttempts.getOrDefault(uuid, 0) + 1;
        failedAttempts.put(uuid, attempts);

        int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", 5);
        if (attempts >= maxAttempts) {
            // Lock IP for 5 minutes
            if (ip != null) {
                ipLockouts.put(ip, System.currentTimeMillis() + (5 * 60 * 1000L));
            }
            player.kick(MM.deserialize(
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<red>Too many incorrect password attempts (" + attempts + "/" + maxAttempts + ").</red><newline>" +
                "<gray>Your IP address is suspended for 5 minutes.</gray>"
            ));
        }
        return attempts;
    }

    public void cleanup(UUID uuid) {
        unauthenticatedPlayers.remove(uuid);
        failedAttempts.remove(uuid);
        BukkitTask tTask = timeoutTasks.remove(uuid);
        if (tTask != null) tTask.cancel();
        BukkitTask rTask = reminderTasks.remove(uuid);
        if (rTask != null) rTask.cancel();
    }
}

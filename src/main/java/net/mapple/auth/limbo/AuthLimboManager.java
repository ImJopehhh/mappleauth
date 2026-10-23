package net.mapple.auth.limbo;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.util.ChatUI;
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

        // Tampilkan pesan awal
        if (isRegistered) {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "AUTENTIKASI AKUN");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK (Terdaftar)</yellow>");
            ChatUI.sendItem(player, "Instruksi", "<white>Ketik <yellow><b>/login <password></b></yellow> untuk bermain.</white>");
            ChatUI.sendFooter(player);
        } else {
            ChatUI.sendHeader(player, "MAPPLEAUTH", "REGISTRASI BARU");
            ChatUI.sendItem(player, "Status", "<yellow>CRACK (Pemain Baru)</yellow>");
            ChatUI.sendItem(player, "Instruksi", "<white>Ketik <yellow><b>/register <password> <confirmPassword></b></yellow> untuk mendaftar.</white>");
            ChatUI.sendFooter(player);
        }

        // Timer timeout 60 detik (auto-kick)
        int timeoutSec = plugin.getConfig().getInt("settings.cracked.timeout-seconds", 60);
        BukkitTask timeoutTask = plugin.getServer().getScheduler().runTaskLater(plugin, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                String kickMsg = plugin.getConfig().getString("messages.timeout-kick",
                    "<gradient:#f5af19:#e17055><b>MappleMC Security</b></gradient><newline><newline>" +
                    "<gray>Batas waktu autentikasi habis (" + timeoutSec + " detik).</gray><newline>" +
                    "<white>Silakan hubungkan kembali dan login tepat waktu.</white>");
                player.kick(MM.deserialize(kickMsg));
            }
        }, timeoutSec * 20L);
        timeoutTasks.put(uuid, timeoutTask);

        // Timer reminder berulang tiap 10 detik
        BukkitTask reminderTask = plugin.getServer().getScheduler().runTaskTimer(plugin, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                if (isRegistered) {
                    ChatUI.sendWarning(player, "Silakan login menggunakan: <yellow><b>/login <password></b></yellow>");
                } else {
                    ChatUI.sendWarning(player, "Silakan mendaftar menggunakan: <yellow><b>/register <password> <confirmPassword></b></yellow>");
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
            // Kunci IP selama 5 menit
            if (ip != null) {
                ipLockouts.put(ip, System.currentTimeMillis() + (5 * 60 * 1000L));
            }
            player.kick(MM.deserialize(
                "<gradient:#f5af19:#e17055><b>MappleMC Security</b></gradient><newline><newline>" +
                "<red>Terlalu banyak percobaan kata sandi yang salah (" + attempts + "/" + maxAttempts + ").</red><newline>" +
                "<gray>Akses IP Anda ditangguhkan selama 5 menit.</gray>"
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

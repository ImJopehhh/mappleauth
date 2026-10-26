package net.mapple.auth.service;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.limbo.AuthLimboManager;
import net.mapple.auth.model.AccountType;
import net.mapple.auth.model.AuthPlayer;
import net.mapple.auth.util.ChatUI;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.mindrot.jbcrypt.BCrypt;

import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class AuthService {

    private final MappleAuth plugin;
    private final AuthLimboManager limboManager;

    public AuthService(MappleAuth plugin, AuthLimboManager limboManager) {
        this.plugin = plugin;
        this.limboManager = limboManager;
    }

    public CompletableFuture<Boolean> register(Player player, String password, String confirmPassword) {
        UUID uuid = player.getUniqueId();
        String username = player.getName();
        String ip = getPlayerIp(player);

        if (password == null || password.length() < 6 || password.length() > 32) {
            ChatUI.sendError(player, "Panjang kata sandi harus antara 6 hingga 32 karakter!");
            return CompletableFuture.completedFuture(false);
        }

        if (!password.equals(confirmPassword)) {
            ChatUI.sendError(player, "Konfirmasi kata sandi tidak cocok!");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isPresent() && optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "Akun Anda sudah terdaftar! Silakan login menggunakan /login <password>.");
                return CompletableFuture.completedFuture(false);
            }

            // Hash password dengan BCrypt (work factor 10)
            String salt = BCrypt.gensalt(10);
            String hash = BCrypt.hashpw(password, salt);

            int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
            Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600 * 1000L));
            Timestamp now = new Timestamp(System.currentTimeMillis());

            AuthPlayer newPlayer = new AuthPlayer(
                uuid,
                username,
                AccountType.CRACK,
                hash,
                false,
                null,
                sessionExpiry,
                now,
                now,
                ip
            );

            return plugin.getAuthRepository().saveOrUpdate(newPlayer).thenApply(v -> {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    limboManager.releaseFromLimbo(player);
                    ChatUI.sendSuccess(player, "Registrasi berhasil! Selamat datang di MappleMC.");
                    ChatUI.sendInfo(player, "Sesi auto-login aktif selama " + sessionHours + " jam untuk IP Anda.");
                    player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                });
                return true;
            });
        });
    }

    public CompletableFuture<Boolean> login(Player player, String password) {
        UUID uuid = player.getUniqueId();
        String ip = getPlayerIp(player);

        if (!limboManager.isUnauthenticated(uuid)) {
            ChatUI.sendInfo(player, "Anda sudah terotentikasi dan berada di dalam permainan.");
            return CompletableFuture.completedFuture(true);
        }

        if (limboManager.isIpLocked(ip)) {
            long remaining = limboManager.getRemainingLockoutSeconds(ip);
            ChatUI.sendError(player, "IP Anda sedang ditangguhkan karena terlalu banyak kesalahan. Sisa: " + remaining + " detik.");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isEmpty() || !optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "Akun ini belum terdaftar! Silakan gunakan: /register <password> <confirmPassword>");
                return CompletableFuture.completedFuture(false);
            }

            AuthPlayer authPlayer = optPlayer.get();
            String storedHash = authPlayer.getPasswordHash();

            if (storedHash == null || storedHash.isEmpty()) {
                ChatUI.sendError(player, "Kata sandi belum disetel untuk akun ini. Silakan hubungi staf.");
                return CompletableFuture.completedFuture(false);
            }

            boolean passwordMatches;
            try {
                passwordMatches = BCrypt.checkpw(password, storedHash);
            } catch (Exception e) {
                passwordMatches = false;
            }

            if (!passwordMatches) {
                int attempts = limboManager.recordFailedAttempt(player, ip);
                int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", 5);
                if (attempts < maxAttempts) {
                    ChatUI.sendError(player, "Kata sandi salah! Percobaan: " + attempts + "/" + maxAttempts + ".");
                    player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1.0f, 0.8f);
                }
                return CompletableFuture.completedFuture(false);
            }

            // Kata sandi benar! Buat sesi auto-login 3 jam
            int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
            Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600 * 1000L));

            return plugin.getAuthRepository().updateSessionExpiry(uuid, ip, sessionExpiry).thenApply(v -> {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    limboManager.releaseFromLimbo(player);
                    ChatUI.sendSuccess(player, "Login berhasil! Selamat bermain.");
                    ChatUI.sendInfo(player, "Sesi auto-login aktif selama " + sessionHours + " jam untuk IP Anda.");
                    player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                });
                return true;
            });
        });
    }

    public CompletableFuture<Boolean> logout(Player player) {
        UUID uuid = player.getUniqueId();
        return plugin.getAuthRepository().clearSession(uuid).thenApply(v -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                limboManager.cleanup(uuid);
                String kickMsg = plugin.getConfig().getString("messages.logout-kick",
                        "<gradient:#f5af19:#e17055><b>MappleMC Security</b></gradient><newline><newline>" +
                        "<green>Anda telah berhasil logout dari server.</green><newline>" +
                        "<gray>Sesi auto-login Anda telah dicabut.<newline>" +
                        "<white>Silakan hubungkan kembali untuk masuk ke server.</white>");
                try {
                    player.kick(MiniMessage.miniMessage().deserialize(kickMsg));
                } catch (Throwable t) {
                    player.kickPlayer("Anda telah berhasil logout dari server.");
                }
            });
            return true;
        });
    }

    public CompletableFuture<Boolean> changePassword(Player player, String oldPassword, String newPassword) {
        UUID uuid = player.getUniqueId();

        if (newPassword == null || newPassword.length() < 6 || newPassword.length() > 32) {
            ChatUI.sendError(player, "Kata sandi baru harus antara 6 hingga 32 karakter!");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isEmpty() || !optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "Akun tidak ditemukan atau belum terdaftar.");
                return CompletableFuture.completedFuture(false);
            }

            AuthPlayer authPlayer = optPlayer.get();
            if (authPlayer.isOfficial()) {
                ChatUI.sendError(player, "Akun Official tidak menggunakan kata sandi lokal server.");
                return CompletableFuture.completedFuture(false);
            }

            String currentHash = authPlayer.getPasswordHash();
            if (currentHash != null && !BCrypt.checkpw(oldPassword, currentHash)) {
                ChatUI.sendError(player, "Kata sandi lama yang Anda masukkan salah!");
                return CompletableFuture.completedFuture(false);
            }

            String newHash = BCrypt.hashpw(newPassword, BCrypt.gensalt(10));
            return plugin.getAuthRepository().updatePassword(uuid, newHash).thenApply(v -> {
                ChatUI.sendSuccess(player, "Kata sandi berhasil diperbarui!");
                player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.5f);
                return true;
            });
        });
    }

    public String getPlayerIp(Player player) {
        InetSocketAddress address = player.getAddress();
        if (address != null && address.getAddress() != null) {
            return address.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}

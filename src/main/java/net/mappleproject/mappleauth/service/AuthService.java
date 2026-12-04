package net.mappleproject.mappleauth.service;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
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
            ChatUI.sendError(player, "Password length must be between 6 and 32 characters!");
            return CompletableFuture.completedFuture(false);
        }

        if (!password.equals(confirmPassword)) {
            ChatUI.sendError(player, "Password confirmation does not match!");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isPresent() && optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "Your account is already registered! Please log in using /login <password>.");
                return CompletableFuture.completedFuture(false);
            }

            return CompletableFuture.supplyAsync(
                    () -> BCrypt.hashpw(password, BCrypt.gensalt(10)),
                    PluginExecutors.safeBcryptExecutor(plugin)
            ).thenCompose(hash -> {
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
                    if (plugin.getAltDetectionService() != null) {
                        plugin.getAltDetectionService().trackJoin(player, ip);
                    }
                    SchedulerUtil.runEntity(plugin, player, () -> {
                        limboManager.releaseFromLimbo(player);
                        ChatUI.sendSuccess(player, "Registration successful! Welcome to MappleAuth.");
                        ChatUI.sendInfo(player, "Auto-login session is now active.");
                        player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                    });
                    return true;
                });
            });
        });
    }

    public CompletableFuture<Boolean> login(Player player, String password) {
        UUID uuid = player.getUniqueId();
        String ip = getPlayerIp(player);

        if (!limboManager.isUnauthenticated(uuid)) {
            ChatUI.sendInfo(player, "You are already authenticated and in the game.");
            return CompletableFuture.completedFuture(true);
        }

        if (limboManager.isIpLocked(ip)) {
            long remaining = limboManager.getRemainingLockoutSeconds(ip);
            ChatUI.sendError(player, "Your IP is suspended due to too many failed attempts. Remaining: " + remaining + " seconds.");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isEmpty() || !optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "This account is not registered! Please use: /register <password> <confirmPassword>");
                return CompletableFuture.completedFuture(false);
            }

            AuthPlayer authPlayer = optPlayer.get();
            String storedHash = authPlayer.getPasswordHash();

            if (storedHash == null || storedHash.isEmpty()) {
                ChatUI.sendError(player, "Password has not been set for this account. Please contact staff.");
                return CompletableFuture.completedFuture(false);
            }

            return CompletableFuture.supplyAsync(() -> {
                try {
                    return BCrypt.checkpw(password, storedHash);
                } catch (Exception e) {
                    return false;
                }
            }, PluginExecutors.safeBcryptExecutor(plugin)).thenCompose(passwordMatches -> {
                if (!passwordMatches) {
                    int attempts = limboManager.recordFailedAttempt(player, ip);
                    int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", 5);
                    if (attempts < maxAttempts) {
                        SchedulerUtil.runEntity(plugin, player, () -> {
                            ChatUI.sendError(player, "Incorrect password! Attempts: " + attempts + "/" + maxAttempts + ".");
                            player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1.0f, 0.8f);
                        });
                    }
                    return CompletableFuture.completedFuture(false);
                }

                // Create auto-login session
                int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600 * 1000L));

                return plugin.getAuthRepository().updateSessionExpiry(uuid, ip, sessionExpiry).thenApply(v -> {
                    if (plugin.getAltDetectionService() != null) {
                        plugin.getAltDetectionService().trackJoin(player, ip);
                    }
                    SchedulerUtil.runEntity(plugin, player, () -> {
                        limboManager.releaseFromLimbo(player);
                        ChatUI.sendSuccess(player, "Login successful! Enjoy the game.");
                        ChatUI.sendInfo(player, "Auto-login session is now active.");
                        player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                    });
                    return true;
                });
            });
        });
    }

    public CompletableFuture<Boolean> logout(Player player) {
        UUID uuid = player.getUniqueId();
        return plugin.getAuthRepository().clearSession(uuid).thenApply(v -> {
            SchedulerUtil.runEntity(plugin, player, () -> {
                limboManager.cleanup(uuid);
                String kickMsg = plugin.getConfig().getString("messages.logout-kick",
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<green>You have successfully logged out from the server.</green><newline>" +
                        "<gray>Your auto-login session has been terminated.<newline>" +
                        "<white>Please reconnect to log in again.</white>");
                player.kick(MiniMessage.miniMessage().deserialize(kickMsg));
            });
            return true;
        });
    }

    public CompletableFuture<Boolean> changePassword(Player player, String oldPassword, String newPassword) {
        UUID uuid = player.getUniqueId();

        if (newPassword == null || newPassword.length() < 6 || newPassword.length() > 32) {
            ChatUI.sendError(player, "New password must be between 6 and 32 characters!");
            return CompletableFuture.completedFuture(false);
        }

        return plugin.getAuthRepository().findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isEmpty() || !optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "Account not found or not registered.");
                return CompletableFuture.completedFuture(false);
            }

            AuthPlayer authPlayer = optPlayer.get();
            if (authPlayer.isOfficial()) {
                ChatUI.sendError(player, "Official accounts do not have a password!");
                return CompletableFuture.completedFuture(false);
            }

            String currentHash = authPlayer.getPasswordHash();
            return CompletableFuture.supplyAsync(() -> {
                if (currentHash != null && !BCrypt.checkpw(oldPassword, currentHash)) {
                    return null;
                }
                return BCrypt.hashpw(newPassword, BCrypt.gensalt(10));
            }, PluginExecutors.safeBcryptExecutor(plugin)).thenCompose(newHash -> {
                if (newHash == null) {
                    ChatUI.sendError(player, "Current password entered is incorrect!");
                    return CompletableFuture.completedFuture(false);
                }
                return plugin.getAuthRepository().updatePassword(uuid, newHash).thenApply(v -> {
                    SchedulerUtil.runEntity(plugin, player, () -> {
                        ChatUI.sendSuccess(player, "Password updated successfully!");
                        player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.5f);
                    });
                    return true;
                });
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

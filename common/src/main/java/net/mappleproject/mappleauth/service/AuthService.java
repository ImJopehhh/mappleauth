package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.AuthSessionGateway;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.mindrot.jbcrypt.BCrypt;

import java.sql.Timestamp;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class AuthService {

    private final PlatformAdapter plugin;
    private final AuthRepository authRepository;
    private final AuthSessionGateway gateway;
    private volatile ActivityLogService activityLogService;

    public AuthService(PlatformAdapter plugin, AuthRepository authRepository, AuthSessionGateway gateway) {
        this.plugin = plugin;
        this.authRepository = authRepository;
        this.gateway = gateway;
    }

    public void setActivityLogService(ActivityLogService activityLogService) {
        this.activityLogService = activityLogService;
    }

    public CompletableFuture<Boolean> register(PlatformPlayer player, String password, String confirmPassword) {
        UUID uuid = player.getUniqueId();
        String username = player.getName();
        String ip = player.getIp();

        var validationError = validateNewPassword(password, username);
        if (validationError.isPresent()) {
            ChatUI.sendError(player, validationError.get());
            return CompletableFuture.completedFuture(false);
        }

        if (!password.equals(confirmPassword)) {
            ChatUI.sendError(player, "Password confirmation does not match!");
            return CompletableFuture.completedFuture(false);
        }

        return authRepository.findByUuid(uuid).thenCompose(optPlayer -> {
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

                boolean tosAccepted = optPlayer.isPresent() && optPlayer.get().isTosAccepted();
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
                        ip,
                        tosAccepted
                );

                return authRepository.saveOrUpdate(newPlayer).thenApply(v -> {
                    if (activityLogService != null) {
                        activityLogService.log(ActivityEventType.REGISTER, uuid, username, null, null, ip, "CRACK");
                    }
                    gateway.onAuthSuccess(player, ip, true);
                    return true;
                });
            });
        });
    }

    public CompletableFuture<Boolean> login(PlatformPlayer player, String password) {
        UUID uuid = player.getUniqueId();
        String ip = player.getIp();

        if (!gateway.isUnauthenticated(uuid)) {
            ChatUI.sendInfo(player, "You are already authenticated and in the game.");
            return CompletableFuture.completedFuture(true);
        }

        if (gateway.isIpLocked(ip)) {
            long remaining = gateway.getRemainingLockoutSeconds(ip);
            ChatUI.sendError(player, "Your IP is suspended due to too many failed attempts. Remaining: " + remaining + " seconds.");
            return CompletableFuture.completedFuture(false);
        }

        return authRepository.findByUuid(uuid).thenCompose(optPlayer -> {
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
                    int attempts = gateway.recordFailedAttempt(player, ip);
                    int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", 5);
                    boolean isSjb = gateway.isSjbSession(uuid);
                    if (activityLogService != null) {
                        activityLogService.log(
                                isSjb ? ActivityEventType.SJB_PASSWORD_FAIL_ATTEMPT : ActivityEventType.PASSWORD_FAIL_ATTEMPT,
                                uuid,
                                player.getName(),
                                null,
                                null,
                                ip,
                                "Attempt " + attempts + "/" + maxAttempts
                        );
                        if (attempts >= maxAttempts) {
                            activityLogService.markSkipQuitLogout(uuid);
                            activityLogService.log(
                                    isSjb ? ActivityEventType.SJB_LOGIN_LOCKOUT : ActivityEventType.LOGIN_LOCKOUT,
                                    uuid,
                                    player.getName(),
                                    null,
                                    null,
                                    ip,
                                    "IP suspended (" + maxAttempts + " attempts)"
                            );
                        }
                    }
                    if (attempts < maxAttempts) {
                        ChatUI.sendError(player, "Incorrect password! Attempts: " + attempts + "/" + maxAttempts + ".");
                    }
                    return CompletableFuture.completedFuture(false);
                }

                int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600 * 1000L));

                return authRepository.updateSessionExpiry(uuid, ip, sessionExpiry).thenApply(v -> {
                    if (activityLogService != null) {
                        boolean isSjb = gateway.isSjbSession(uuid);
                        activityLogService.log(
                                isSjb ? ActivityEventType.SJB_LOGIN : ActivityEventType.LOGIN,
                                uuid,
                                player.getName(),
                                null,
                                null,
                                ip,
                                "CRACK"
                        );
                    }
                    gateway.onAuthSuccess(player, ip, false);
                    return true;
                });
            });
        });
    }

    public CompletableFuture<Boolean> logout(PlatformPlayer player) {
        UUID uuid = player.getUniqueId();
        return authRepository.clearSession(uuid).thenApply(v -> {
            if (activityLogService != null) {
                activityLogService.markSkipQuitLogout(uuid);
                boolean isSjb = gateway.isSjbSession(uuid);
                activityLogService.log(
                        isSjb ? ActivityEventType.SJB_LOGOUT : ActivityEventType.LOGOUT,
                        uuid,
                        player.getName(),
                        null,
                        null,
                        player.getIp(),
                        "Manual /logout"
                );
            }
            gateway.onLogout(player);
            return true;
        });
    }

    public CompletableFuture<Boolean> changePassword(PlatformPlayer player, String oldPassword, String newPassword) {
        UUID uuid = player.getUniqueId();

        var validationError = validateNewPassword(newPassword, player.getName());
        if (validationError.isPresent()) {
            ChatUI.sendError(player, validationError.get());
            return CompletableFuture.completedFuture(false);
        }

        return authRepository.findByUuid(uuid).thenCompose(optPlayer -> {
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
                return authRepository.updatePassword(uuid, newHash).thenApply(v -> {
                    if (activityLogService != null) {
                        boolean isSjb = gateway.isSjbSession(uuid);
                        activityLogService.log(
                                isSjb ? ActivityEventType.SJB_PASSWORD_CHANGE : ActivityEventType.PASSWORD_CHANGE,
                                uuid,
                                player.getName(),
                                null,
                                null,
                                player.getIp(),
                                "Password updated"
                        );
                    }
                    ChatUI.sendSuccess(player, "Password updated successfully!");
                    gateway.onPasswordChanged(player);
                    return true;
                });
            });
        });
    }

    private java.util.Optional<String> validateNewPassword(String password, String username) {
        boolean blockUsername = plugin.getConfig().getBoolean("settings.cracked.block-username-as-password", true);
        java.util.List<String> blocked = plugin.getConfig().getStringList("settings.cracked.blocked-passwords");
        return PasswordSecurityValidator.validate(password, username, blockUsername, blocked);
    }
}

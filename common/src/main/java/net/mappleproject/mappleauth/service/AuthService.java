package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.AuthSessionGateway;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.PasswordResetRepository;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.mindrot.jbcrypt.BCrypt;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class AuthService {

    private static final char[] RESET_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();
    private static final int RESET_CODE_LENGTH = 8;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final PlatformAdapter plugin;
    private final AuthRepository authRepository;
    private final AuthSessionGateway gateway;
    private volatile ActivityLogService activityLogService;
    private volatile PasswordResetRepository passwordResetRepository;
    private volatile ResetCodeGuard resetCodeGuard;

    public AuthService(PlatformAdapter plugin, AuthRepository authRepository, AuthSessionGateway gateway) {
        this.plugin = plugin;
        this.authRepository = authRepository;
        this.gateway = gateway;
    }

    public void setActivityLogService(ActivityLogService activityLogService) {
        this.activityLogService = activityLogService;
    }

    public void setPasswordResetSupport(PasswordResetRepository passwordResetRepository, ResetCodeGuard resetCodeGuard) {
        this.passwordResetRepository = passwordResetRepository;
        this.resetCodeGuard = resetCodeGuard;
    }

    public static String generateResetCode() {
        StringBuilder sb = new StringBuilder(RESET_CODE_LENGTH);
        for (int i = 0; i < RESET_CODE_LENGTH; i++) {
            sb.append(RESET_CODE_ALPHABET[SECURE_RANDOM.nextInt(RESET_CODE_ALPHABET.length)]);
        }
        return sb.toString();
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
        String username = player.getName();

        if (!gateway.isUnauthenticated(uuid)) {
            ChatUI.sendInfo(player, "You are already authenticated and in the game.");
            return CompletableFuture.completedFuture(true);
        }

        long remaining = gateway.getRemainingLockoutSeconds(username);
        if (remaining > 0L) {
            ChatUI.sendError(player, "Too many incorrect password attempts. Please wait <yellow>"
                    + DurationParser.formatDuration(remaining) + "</yellow> before trying again.");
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
                    UsernameLockoutGuard.FailureOutcome outcome = gateway.recordFailedAttempt(player, ip);
                    boolean isSjb = gateway.isSjbSession(uuid);
                    if (activityLogService != null) {
                        activityLogService.log(
                                isSjb ? ActivityEventType.SJB_PASSWORD_FAIL_ATTEMPT : ActivityEventType.PASSWORD_FAIL_ATTEMPT,
                                uuid,
                                username,
                                null,
                                null,
                                ip,
                                "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                        );
                        if (outcome.triggeredKick()) {
                            activityLogService.markSkipQuitLogout(uuid);
                            activityLogService.log(
                                    isSjb ? ActivityEventType.SJB_LOGIN_LOCKOUT : ActivityEventType.LOGIN_LOCKOUT,
                                    uuid,
                                    username,
                                    null,
                                    null,
                                    ip,
                                    "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                                            + " (" + outcome.attemptsInCycle() + " attempts)"
                            );
                        }
                    }
                    if (!outcome.triggeredKick()) {
                        ChatUI.sendError(player, "Incorrect password! Attempts: <yellow>"
                                + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + "</yellow>.");
                    }
                    return CompletableFuture.completedFuture(false);
                }

                gateway.clearFailedAttempts(username);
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

    public CompletableFuture<Boolean> resetPasswordWithCode(
            PlatformPlayer player,
            String rawCode,
            String newPassword,
            String repeatPassword
    ) {
        UUID uuid = player.getUniqueId();
        String username = player.getName();
        String ip = player.getIp();

        if (!gateway.isUnauthenticated(uuid)) {
            ChatUI.sendError(player, "You are already logged in. Use <yellow>/changepassword <oldPassword> <newPassword></yellow> instead.");
            return CompletableFuture.completedFuture(false);
        }

        if (passwordResetRepository == null || resetCodeGuard == null) {
            ChatUI.sendError(player, "Password reset service is not available.");
            return CompletableFuture.completedFuture(false);
        }

        long lockedSec = resetCodeGuard.getRemainingLockoutSeconds(username);
        if (lockedSec > 0L) {
            ChatUI.sendError(player, "Too many invalid reset attempts. Please wait <yellow>"
                    + DurationParser.formatDuration(lockedSec) + "</yellow> before trying again.");
            return CompletableFuture.completedFuture(false);
        }

        if (rawCode == null || rawCode.isBlank()) {
            ChatUI.sendError(player, "Usage: /resetpassword <code> <newpassword> <repeatpassword>");
            return CompletableFuture.completedFuture(false);
        }

        if (!newPassword.equals(repeatPassword)) {
            ChatUI.sendError(player, "Password confirmation does not match!");
            return CompletableFuture.completedFuture(false);
        }

        var validationError = validateNewPassword(newPassword, username);
        if (validationError.isPresent()) {
            ChatUI.sendError(player, validationError.get());
            return CompletableFuture.completedFuture(false);
        }

        return authRepository.findByUuid(uuid).thenCompose(optPlayer -> {
            if (optPlayer.isEmpty() || !optPlayer.get().isRegistered()) {
                ChatUI.sendError(player, "This account is not registered! Please use: /register <password> <confirmPassword>");
                return CompletableFuture.completedFuture(false);
            }
            if (optPlayer.get().isOfficial()) {
                ChatUI.sendError(player, "Official accounts do not have a password!");
                return CompletableFuture.completedFuture(false);
            }

            return passwordResetRepository.consumeValidCode(uuid, rawCode).thenCompose(validCode -> {
                if (!validCode) {
                    UsernameLockoutGuard.FailureOutcome outcome = resetCodeGuard.recordFailure(username);
                    if (activityLogService != null) {
                        activityLogService.log(
                                ActivityEventType.RESET_CODE_FAIL_ATTEMPT,
                                uuid,
                                username,
                                null,
                                null,
                                ip,
                                "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                        );
                        if (outcome.triggeredKick()) {
                            activityLogService.markSkipQuitLogout(uuid);
                            activityLogService.log(
                                    ActivityEventType.RESET_CODE_LOCKOUT,
                                    uuid,
                                    username,
                                    null,
                                    null,
                                    ip,
                                    "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                            );
                        }
                    }
                    if (outcome.triggeredKick()) {
                        String lockText = DurationParser.formatDuration(outcome.lockDurationSeconds());
                        player.kickMiniMessage(
                                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                        + "<red>Too many invalid password reset code attempts ("
                                        + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + ").</red><newline>"
                                        + "<gray>Locked for <yellow>" + lockText + "</yellow>. Please try again later.</gray>"
                        );
                    } else {
                        ChatUI.sendError(player, "Invalid or expired reset code! Attempts: <yellow>"
                                + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + "</yellow>.");
                    }
                    return CompletableFuture.completedFuture(false);
                }

                return CompletableFuture.supplyAsync(
                        () -> BCrypt.hashpw(newPassword, BCrypt.gensalt(10)),
                        PluginExecutors.safeBcryptExecutor(plugin)
                ).thenCompose(hash -> authRepository.updatePassword(uuid, hash)
                        .thenCompose(v -> authRepository.clearSession(uuid))
                ).thenApply(v -> {
                    resetCodeGuard.clearSuccess(username);
                    gateway.clearFailedAttempts(username);
                    if (activityLogService != null) {
                        activityLogService.log(
                                ActivityEventType.RESET_PASSWORD,
                                uuid,
                                username,
                                null,
                                null,
                                ip,
                                "Password reset via temporary code"
                        );
                    }
                    gateway.onPasswordChanged(player);
                    ChatUI.sendSuccess(player, "Your password has been reset! Please log in with <yellow><b>/login \\<newpassword></b></yellow>.");
                    return true;
                });
            });
        });
    }

    public java.util.Optional<String> validateNewPassword(String password, String username) {
        return validateNewPassword(plugin, password, username);
    }

    public static java.util.Optional<String> validateNewPassword(PlatformAdapter plugin, String password, String username) {
        boolean blockUsername = plugin.getConfig().getBoolean("settings.cracked.block-username-as-password", true);
        java.util.List<String> blocked = plugin.getConfig().getStringList("settings.cracked.blocked-passwords");
        return PasswordSecurityValidator.validate(password, username, blockUsername, blocked);
    }
}

package net.mappleproject.mappleauth.dialog;

import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.mindrot.jbcrypt.BCrypt;

import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;

/**
 * Standalone Paper backend for {@link PreJoinDialogAuthListener} directly backed by local JDBC repositories.
 */
public class StandalonePreJoinAuthBackend implements PreJoinAuthBackend {

    private final MappleAuth plugin;
    private final AtomicReference<AuthPlayer> cachedPlayer = new AtomicReference<>();

    public StandalonePreJoinAuthBackend(MappleAuth plugin) {
        this.plugin = plugin;
    }

    @Override
    public CompletableFuture<SessionConfig> loadConfigState(UUID uuid, String username, String ip, boolean flaggedOfficialHint) {
        boolean dialogEnabled = plugin.getConfig().getBoolean("settings.cracked.pre-join-dialog.enabled", true);
        String uiMode = plugin.getConfig().getString(
                "settings.cracked.pre-join-dialog.mode",
                plugin.getConfig().getString("settings.cracked.auth-ui-mode", "DIALOG")
        );
        if (!dialogEnabled || "LIMBO".equalsIgnoreCase(uiMode)) {
            return CompletableFuture.completedFuture(ineligible());
        }

        long timeoutSec = Math.max(15L, plugin.getConfig().getLong(
                "settings.cracked.pre-join-dialog.dialog-timeout-seconds",
                plugin.getConfig().getLong("settings.cracked.dialog-timeout-seconds", 120L)
        ));
        int maxGlobal = Math.max(1, plugin.getConfig().getInt(
                "settings.cracked.pre-join-dialog.max-pending-global",
                plugin.getConfig().getInt("settings.cracked.max-pending-config-global", 60)
        ));
        int maxPerIp = Math.max(1, plugin.getConfig().getInt(
                "settings.cracked.pre-join-dialog.max-pending-per-ip",
                plugin.getConfig().getInt("settings.cracked.max-pending-config-per-ip", 2)
        ));

        return plugin.getAuthRepository().findByUuid(uuid).thenApply(optPlayer -> {
            optPlayer.ifPresent(cachedPlayer::set);
            boolean isRegistered = optPlayer.isPresent() && optPlayer.get().isRegistered();
            boolean tosAccepted = optPlayer.isPresent() && optPlayer.get().isTosAccepted();
            boolean hasActiveSession = optPlayer.isPresent() && optPlayer.get().isSessionActive(ip);
            if (hasActiveSession) {
                return ineligible();
            }
            boolean tosDialogEnabled = plugin.getConfig().getBoolean("settings.enable-tos-dialog", true);
            boolean requireTos = TosDialogPolicy.shouldShowTos(isRegistered, tosAccepted, flaggedOfficialHint, tosDialogEnabled);
            long pwLockSec = plugin.getLimboManager().getPasswordLockoutGuard().getRemainingLockoutSeconds(username);
            return new SessionConfig(
                    true,
                    isRegistered,
                    requireTos,
                    uiMode,
                    timeoutSec,
                    maxGlobal,
                    maxPerIp,
                    pwLockSec,
                    pwLockSec > 0L ? "Too many incorrect password attempts." : ""
            );
        }).exceptionally(ex -> {
            plugin.getLogger().warning("[PreJoinDialog] Failed loading player " + username + "; falling back to Limbo: " + ex.getMessage());
            return ineligible();
        });
    }

    @Override
    public CompletableFuture<SubmitOutcome> register(
            UUID uuid,
            String username,
            String ip,
            String password,
            String confirmPassword,
            boolean tosAgreed,
            boolean requireTos
    ) {
        if (requireTos && !tosAgreed) {
            return CompletableFuture.completedFuture(
                    SubmitOutcome.retry("You must check the ToS risk acknowledgement box to proceed.")
            );
        }
        if (!password.equals(confirmPassword)) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry("Password confirmation does not match!"));
        }
        Optional<String> validationError = plugin.getAuthService().validateNewPassword(password, username);
        if (validationError.isPresent()) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry(validationError.get()));
        }

        return CompletableFuture.supplyAsync(
                () -> BCrypt.hashpw(password, BCrypt.gensalt(10)),
                PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())
        ).thenAcceptAsync(hash -> {
            int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
            long nowMs = System.currentTimeMillis();
            Timestamp now = new Timestamp(nowMs);
            Timestamp sessionExpiry = new Timestamp(nowMs + (sessionHours * 3600L * 1000L));

            AuthPlayer newPlayer = new AuthPlayer(
                    uuid, username, AccountType.CRACK, hash, false, null,
                    sessionExpiry, now, now, ip, requireTos
            );
            plugin.getAuthRepository().saveOrUpdate(newPlayer).join();
            cachedPlayer.set(newPlayer);
            if (plugin.getActivityLogService() != null) {
                if (requireTos) {
                    plugin.getActivityLogService().log(ActivityEventType.TOS_ACCEPT, uuid, username, null, null, ip, "Pre-Join Dialog");
                }
                plugin.getActivityLogService().log(ActivityEventType.REGISTER, uuid, username, null, null, ip, "CRACK");
            }
        }, PluginExecutors.safeDbExecutor(plugin.getPlatformAdapter()))
                .thenApply(v -> SubmitOutcome.authenticated(AuthAction.REGISTER))
                .exceptionally(ex -> {
                    plugin.getLogger().log(Level.SEVERE, "[PreJoinDialog] Register failed for " + username, ex);
                    return SubmitOutcome.retry("Registration failed due to internal error. Please try again.");
                });
    }

    @Override
    public CompletableFuture<SubmitOutcome> login(UUID uuid, String username, String ip, String password) {
        UsernameLockoutGuard pwGuard = plugin.getLimboManager().getPasswordLockoutGuard();
        long lockedSec = pwGuard.getRemainingLockoutSeconds(username);
        if (lockedSec > 0L) {
            return CompletableFuture.completedFuture(
                    SubmitOutcome.locked("Too many incorrect password attempts.", lockedSec)
            );
        }

        CompletableFuture<Optional<AuthPlayer>> playerFuture = cachedPlayer.get() != null
                ? CompletableFuture.completedFuture(Optional.of(cachedPlayer.get()))
                : plugin.getAuthRepository().findByUuid(uuid);

        return playerFuture.thenCompose(optPlayer -> {
            AuthPlayer currentPlayer = optPlayer.orElse(null);
            String storedHash = currentPlayer != null ? currentPlayer.getPasswordHash() : null;
            if (storedHash == null || storedHash.isEmpty()) {
                return CompletableFuture.completedFuture(
                        SubmitOutcome.retry("Password has not been set for this account. Contact staff.")
                );
            }
            return CompletableFuture.supplyAsync(() -> {
                try {
                    return BCrypt.checkpw(password, storedHash);
                } catch (Exception e) {
                    return false;
                }
            }, PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())).thenApplyAsync(matches -> {
                if (!matches) {
                    int maxAttempts = plugin.getConfig().getInt(
                            "settings.cracked.max-failed-attempts", UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS);
                    UsernameLockoutGuard.FailureOutcome outcome = pwGuard.recordFailure(username, maxAttempts);
                    if (plugin.getActivityLogService() != null) {
                        plugin.getActivityLogService().log(
                                ActivityEventType.PASSWORD_FAIL_ATTEMPT, uuid, username, null, null, ip,
                                "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                        );
                        if (outcome.triggeredKick()) {
                            plugin.getActivityLogService().log(
                                    ActivityEventType.LOGIN_LOCKOUT, uuid, username, null, null, ip,
                                    "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                                            + " (" + outcome.attemptsInCycle() + " attempts)"
                            );
                        }
                    }
                    if (outcome.triggeredKick()) {
                        return SubmitOutcome.locked(
                                "Too many incorrect password attempts (" + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + ").",
                                outcome.lockDurationSeconds()
                        );
                    }
                    return SubmitOutcome.retry("Incorrect password! Attempts: <yellow>"
                            + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + "</yellow>.");
                }

                pwGuard.clearSuccess(username);
                int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600L * 1000L));
                plugin.getAuthRepository().updateSessionExpiry(uuid, ip, sessionExpiry).join();
                if (plugin.getActivityLogService() != null) {
                    plugin.getActivityLogService().log(ActivityEventType.LOGIN, uuid, username, null, null, ip, "CRACK");
                }
                return SubmitOutcome.authenticated(AuthAction.LOGIN);
            }, PluginExecutors.safeDbExecutor(plugin.getPlatformAdapter()));
        }).exceptionally(ex -> {
            plugin.getLogger().log(Level.SEVERE, "[PreJoinDialog] Login failed for " + username, ex);
            return SubmitOutcome.retry("Login failed due to internal error. Please try again.");
        });
    }

    @Override
    public CompletableFuture<SubmitOutcome> resetPassword(
            UUID uuid,
            String username,
            String ip,
            String rawCode,
            String newPassword,
            String repeatPassword
    ) {
        if (plugin.getPasswordResetRepository() == null || plugin.getResetCodeGuard() == null) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry("Password reset service is not available."));
        }
        long lockedSec = plugin.getResetCodeGuard().getRemainingLockoutSeconds(username);
        if (lockedSec > 0L) {
            return CompletableFuture.completedFuture(
                    SubmitOutcome.locked("Too many invalid password reset code attempts.", lockedSec)
            );
        }
        if (rawCode == null || rawCode.isBlank()) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry("Reset code cannot be empty."));
        }
        if (!newPassword.equals(repeatPassword)) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry("Password confirmation does not match!"));
        }
        Optional<String> validationError = plugin.getAuthService().validateNewPassword(newPassword, username);
        if (validationError.isPresent()) {
            return CompletableFuture.completedFuture(SubmitOutcome.retry(validationError.get()));
        }

        return plugin.getPasswordResetRepository().consumeValidCode(uuid, rawCode).thenApplyAsync(validCode -> {
            if (!validCode) {
                UsernameLockoutGuard.FailureOutcome outcome = plugin.getResetCodeGuard().recordFailure(username);
                if (plugin.getActivityLogService() != null) {
                    plugin.getActivityLogService().log(
                            ActivityEventType.RESET_CODE_FAIL_ATTEMPT, uuid, username, null, null, ip,
                            "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                    );
                    if (outcome.triggeredKick()) {
                        plugin.getActivityLogService().log(
                                ActivityEventType.RESET_CODE_LOCKOUT, uuid, username, null, null, ip,
                                "Locked for " + DurationParser.formatDuration(outcome.lockDurationSeconds())
                        );
                    }
                }
                if (outcome.triggeredKick()) {
                    return SubmitOutcome.locked(
                            "Too many invalid password reset code attempts (" + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + ").",
                            outcome.lockDurationSeconds()
                    );
                }
                return SubmitOutcome.retry("Invalid or expired reset code! Attempts: <yellow>"
                        + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + "</yellow>.");
            }

            String newHash = BCrypt.hashpw(newPassword, BCrypt.gensalt(10));
            plugin.getAuthRepository().updatePassword(uuid, newHash).join();
            plugin.getAuthRepository().clearSession(uuid).join();
            plugin.getResetCodeGuard().clearSuccess(username);
            plugin.getLimboManager().clearFailedAttempts(username);
            if (plugin.getActivityLogService() != null) {
                plugin.getActivityLogService().log(
                        ActivityEventType.RESET_PASSWORD, uuid, username, null, null, ip, "Password reset via Pre-Join Dialog"
                );
            }
            plugin.getAuthRepository().findByUuid(uuid).join().ifPresent(cachedPlayer::set);
            return SubmitOutcome.resetOk("Password reset successful! Please log in with your new password.");
        }, PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())).exceptionally(ex -> {
            plugin.getLogger().log(Level.SEVERE, "[PreJoinDialog] PasswordReset failed for " + username, ex);
            return SubmitOutcome.retry("Password reset failed due to internal error. Please try again.");
        });
    }

    private static SessionConfig ineligible() {
        return new SessionConfig(false, false, false, "LIMBO", 120L, 60, 2, 0L, "");
    }
}

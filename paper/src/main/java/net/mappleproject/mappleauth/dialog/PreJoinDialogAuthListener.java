package net.mappleproject.mappleauth.dialog;

import com.destroystokyo.paper.profile.PlayerProfile;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.protocol.LoginSession;
import net.mappleproject.mappleauth.protocol.PendingConfigLimiter;
import net.mappleproject.mappleauth.protocol.PendingConfigLimiter.AcquireResult;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.mindrot.jbcrypt.BCrypt;

import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;

/**
 * Holds unauthenticated Cracked Java (1.21.6+) clients in Paper's Configuration Phase
 * behind a native Login / Register / Forgot Password dialog before spawning into Play Phase.
 * Falls back transparently to Virtual Limbo for Bedrock (SJB-Crack) and older clients (< 1.21.6).
 */
public class PreJoinDialogAuthListener implements Listener {

    private static final int MIN_DIALOG_PROTOCOL_VERSION = 771; // Minecraft 1.21.6
    private static final long SUBMIT_COOLDOWN_MILLIS = 1000L;
    private static final MiniMessage MM = MiniMessage.miniMessage();

    private enum Outcome {
        AUTHENTICATED,
        DISCONNECTED,
        LOCKED,
        TIMED_OUT
    }

    private final MappleAuth plugin;
    private final PreJoinDialogRenderer renderer;
    private final PreJoinAuthTicketStore ticketStore;

    private volatile PendingConfigLimiter limiter;
    private volatile int cachedGlobalLimit = -1;
    private volatile int cachedPerIpLimit = -1;

    public PreJoinDialogAuthListener(MappleAuth plugin, PreJoinAuthTicketStore ticketStore) {
        this.plugin = plugin;
        this.renderer = new PreJoinDialogRenderer(plugin);
        this.ticketStore = ticketStore;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onConfigure(AsyncPlayerConnectionConfigureEvent event) {
        if (plugin.isDatabaseLockdown() || plugin.isProxyBridgeMode() || plugin.isProxyGuardOnlyMode()) {
            return;
        }
        String uiMode = plugin.getConfig().getString("settings.cracked.auth-ui-mode", "DIALOG");
        if (!"DIALOG".equalsIgnoreCase(uiMode)) {
            return;
        }

        PlayerConfigurationConnection conn = event.getConnection();
        PlayerProfile profile = conn.getProfile();
        UUID uuid = profile.getId();
        String username = profile.getName();
        if (uuid == null || username == null || username.isBlank()) {
            return;
        }

        // Official & Bedrock players proceed directly without Configuration dialog
        if (uuid.version() == 4
                || plugin.getFloodgateService().isBedrockPlayer(uuid)
                || plugin.getFloodgateService().isFloodgateId(uuid)) {
            return;
        }

        InetSocketAddress clientAddr = conn.getClientAddress();
        LoginSession session = (clientAddr != null && plugin.getProtocolListener() != null)
                ? plugin.getProtocolListener().getSession(clientAddr)
                : null;
        if (session != null && session.getAccountType() == AccountType.OFFICIAL) {
            return;
        }

        // Fall back to Virtual Limbo when ViaVersion reports a client older than 1.21.6
        if (!isModernDialogClientSupported(uuid)) {
            return;
        }

        String ip = (clientAddr != null && clientAddr.getAddress() != null)
                ? clientAddr.getAddress().getHostAddress()
                : "127.0.0.1";

        Optional<AuthPlayer> optPlayer;
        try {
            optPlayer = plugin.getAuthRepository().findByUuid(uuid).join();
        } catch (Exception e) {
            plugin.getLogger().warning("[PreJoinDialog] Failed loading player " + username + ": " + e.getMessage());
            return;
        }

        boolean isRegistered = optPlayer.isPresent() && optPlayer.get().isRegistered();
        boolean tosAccepted = optPlayer.isPresent() && optPlayer.get().isTosAccepted();
        boolean hasActiveSession = optPlayer.isPresent() && optPlayer.get().isSessionActive(ip);
        if (hasActiveSession) {
            return;
        }

        boolean flaggedOfficial = session != null && session.isFlaggedCrackedUsingOfficial();
        boolean dialogEnabled = plugin.getConfig().getBoolean("settings.enable-tos-dialog", true);
        boolean requireTos = TosDialogPolicy.shouldShowTos(isRegistered, tosAccepted, flaggedOfficial, dialogEnabled);

        PendingConfigLimiter activeLimiter = resolveLimiter();
        UUID connectionToken = UUID.randomUUID();
        AcquireResult acquired = activeLimiter.tryAcquire(connectionToken, ip);
        if (acquired != AcquireResult.ALLOWED) {
            String busyReason = acquired == AcquireResult.PER_IP_LIMIT
                    ? "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                    + "<yellow>Too many pending login dialogs from your IP address.</yellow><newline>"
                    + "<gray>Please close unused connections and try again.</gray>"
                    : "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                    + "<yellow>Server login queue is temporarily full.</yellow><newline>"
                    + "<gray>Please wait a few moments and reconnect.</gray>";
            conn.disconnect(MM.deserialize(busyReason));
            return;
        }

        CompletableFuture<Outcome> authFuture = new CompletableFuture<>();
        ScheduledTask disconnectWatcher = SchedulerUtil.runAsyncTimer(plugin, () -> {
            if (!conn.isConnected()) {
                authFuture.complete(Outcome.DISCONNECTED);
            }
        }, 2L, 2L);

        try {
            if (isRegistered) {
                showLoginFlow(conn, uuid, username, ip, optPlayer.get(), connectionToken, activeLimiter, authFuture, null, false);
            } else {
                showRegisterFlow(conn, uuid, username, ip, requireTos, connectionToken, activeLimiter, authFuture, null);
            }

            long timeoutSeconds = Math.max(15L, plugin.getConfig().getLong("settings.cracked.dialog-timeout-seconds", 120L));
            try {
                Outcome outcome = authFuture.get(timeoutSeconds, TimeUnit.SECONDS);
                if (outcome != Outcome.AUTHENTICATED) {
                    closeAndDisconnect(conn, MM.deserialize(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                    + "<gray>Authentication cancelled.</gray>"
                    ));
                }
            } catch (TimeoutException te) {
                if (plugin.getActivityLogService() != null) {
                    plugin.getActivityLogService().log(
                            ActivityEventType.AUTH_TIMEOUT,
                            uuid,
                            username,
                            null,
                            null,
                            ip,
                            "Pre-Join Dialog (" + timeoutSeconds + "s)"
                    );
                }
                String timeoutMsg = plugin.getConfig().getString("messages.timeout-kick",
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                + "<gray>Authentication timed out ({timeout} seconds).</gray><newline>"
                                + "<white>Please reconnect and log in promptly.</white>")
                        .replace("{timeout}", String.valueOf(timeoutSeconds));
                closeAndDisconnect(conn, MM.deserialize(timeoutMsg));
            } catch (Exception ex) {
                logInternalDialogFailure("Configure", username, ex);
                closeAndDisconnect(conn, MM.deserialize(plugin.getServiceUnavailableMessage()));
            }
        } finally {
            SchedulerUtil.cancel(disconnectWatcher);
            activeLimiter.release(connectionToken);
        }
    }

    private void showRegisterFlow(
            PlayerConfigurationConnection conn,
            UUID uuid,
            String username,
            String ip,
            boolean requireTos,
            UUID connectionToken,
            PendingConfigLimiter activeLimiter,
            CompletableFuture<Outcome> authFuture,
            String errorMsg
    ) {
        if (!conn.isConnected() || authFuture.isDone()) {
            return;
        }
        var dialog = renderer.createRegisterDialog(
                username,
                requireTos,
                errorMsg,
                (password, confirm, tosAgreed) -> {
                    if (!activeLimiter.tryAcquireSubmit(connectionToken)) {
                        showRegisterFlow(conn, uuid, username, ip, requireTos, connectionToken, activeLimiter, authFuture,
                                "Please wait a second before submitting again.");
                        return;
                    }
                    if (requireTos && !tosAgreed) {
                        showRegisterFlow(conn, uuid, username, ip, true, connectionToken, activeLimiter, authFuture,
                                "You must check the ToS risk acknowledgement box to proceed.");
                        return;
                    }
                    if (!password.equals(confirm)) {
                        showRegisterFlow(conn, uuid, username, ip, requireTos, connectionToken, activeLimiter, authFuture,
                                "Password confirmation does not match!");
                        return;
                    }
                    Optional<String> validationError = plugin.getAuthService().validateNewPassword(password, username);
                    if (validationError.isPresent()) {
                        showRegisterFlow(conn, uuid, username, ip, requireTos, connectionToken, activeLimiter, authFuture,
                                validationError.get());
                        return;
                    }

                    CompletableFuture.supplyAsync(
                            () -> BCrypt.hashpw(password, BCrypt.gensalt(10)),
                            PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())
                    ).thenAcceptAsync(hash -> {
                        int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                        long nowMs = System.currentTimeMillis();
                        Timestamp now = new Timestamp(nowMs);
                        Timestamp sessionExpiry = new Timestamp(nowMs + (sessionHours * 3600L * 1000L));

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
                                requireTos
                        );
                        plugin.getAuthRepository().saveOrUpdate(newPlayer).join();
                        if (plugin.getActivityLogService() != null) {
                            if (requireTos) {
                                plugin.getActivityLogService().log(
                                        ActivityEventType.TOS_ACCEPT, uuid, username, null, null, ip, "Pre-Join Dialog"
                                );
                            }
                            plugin.getActivityLogService().log(
                                    ActivityEventType.REGISTER, uuid, username, null, null, ip, "CRACK"
                            );
                        }
                        ticketStore.issue(uuid, ip, AuthAction.REGISTER);
                        completeAuthenticated(conn, authFuture);
                    }, PluginExecutors.safeDbExecutor(plugin.getPlatformAdapter())).exceptionally(ex -> {
                        logInternalDialogFailure("Register", username, ex);
                        showRegisterFlow(conn, uuid, username, ip, requireTos, connectionToken, activeLimiter, authFuture,
                                "Registration failed due to internal error. Please try again.");
                        return null;
                    });
                },
                () -> disconnectOnUserChoice(conn, authFuture)
        );
        conn.getAudience().showDialog(dialog);
    }

    private void showLoginFlow(
            PlayerConfigurationConnection conn,
            UUID uuid,
            String username,
            String ip,
            AuthPlayer dbPlayer,
            UUID connectionToken,
            PendingConfigLimiter activeLimiter,
            CompletableFuture<Outcome> authFuture,
            String feedbackMessage,
            boolean feedbackIsError
    ) {
        if (!conn.isConnected() || authFuture.isDone()) {
            return;
        }
        AtomicReference<AuthPlayer> playerRef = new AtomicReference<>(dbPlayer);
        var dialog = renderer.createLoginDialog(
                username,
                feedbackMessage,
                feedbackIsError,
                password -> {
                    if (!activeLimiter.tryAcquireSubmit(connectionToken)) {
                        showLoginFlow(conn, uuid, username, ip, playerRef.get(), connectionToken, activeLimiter, authFuture,
                                "Please wait a second before submitting again.", true);
                        return;
                    }
                    UsernameLockoutGuard pwGuard = plugin.getLimboManager().getPasswordLockoutGuard();
                    long lockedSec = pwGuard.getRemainingLockoutSeconds(username);
                    if (lockedSec > 0L) {
                        disconnectWithLock(conn, authFuture, "Too many incorrect password attempts.", lockedSec);
                        return;
                    }

                    AuthPlayer currentPlayer = playerRef.get();
                    String storedHash = currentPlayer != null ? currentPlayer.getPasswordHash() : null;
                    if (storedHash == null || storedHash.isEmpty()) {
                        showLoginFlow(conn, uuid, username, ip, currentPlayer, connectionToken, activeLimiter, authFuture,
                                "Password has not been set for this account. Contact staff.", true);
                        return;
                    }

                    CompletableFuture.supplyAsync(() -> {
                        try {
                            return BCrypt.checkpw(password, storedHash);
                        } catch (Exception e) {
                            return false;
                        }
                    }, PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())).thenAcceptAsync(matches -> {
                        if (!matches) {
                            int maxAttempts = plugin.getConfig().getInt(
                                    "settings.cracked.max-failed-attempts", UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS);
                            UsernameLockoutGuard.FailureOutcome outcome = pwGuard.recordFailure(username, maxAttempts);
                            if (plugin.getActivityLogService() != null) {
                                plugin.getActivityLogService().log(
                                        ActivityEventType.PASSWORD_FAIL_ATTEMPT,
                                        uuid,
                                        username,
                                        null,
                                        null,
                                        ip,
                                        "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                                );
                                if (outcome.triggeredKick()) {
                                    plugin.getActivityLogService().log(
                                            ActivityEventType.LOGIN_LOCKOUT,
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
                            if (outcome.triggeredKick()) {
                                String lockText = DurationParser.formatDuration(outcome.lockDurationSeconds());
                                closeAndDisconnect(conn, MM.deserialize(
                                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                                + "<red>Too many incorrect password attempts (" + outcome.attemptsInCycle()
                                                + "/" + outcome.maxAttempts() + ").</red><newline>"
                                                + "<gray>Locked for <yellow>" + lockText + "</yellow>. Please try again later.</gray>"
                                ));
                                authFuture.complete(Outcome.LOCKED);
                                return;
                            }
                            showLoginFlow(conn, uuid, username, ip, currentPlayer, connectionToken, activeLimiter, authFuture,
                                    "Incorrect password! Attempts: <yellow>" + outcome.attemptsInCycle()
                                            + "/" + outcome.maxAttempts() + "</yellow>.", true);
                            return;
                        }

                        pwGuard.clearSuccess(username);
                        int sessionHours = plugin.getConfig().getInt("settings.cracked.session-duration-hours", 3);
                        Timestamp sessionExpiry = new Timestamp(System.currentTimeMillis() + (sessionHours * 3600L * 1000L));
                        plugin.getAuthRepository().updateSessionExpiry(uuid, ip, sessionExpiry).join();
                        if (plugin.getActivityLogService() != null) {
                            plugin.getActivityLogService().log(
                                    ActivityEventType.LOGIN, uuid, username, null, null, ip, "CRACK"
                            );
                        }
                        ticketStore.issue(uuid, ip, AuthAction.LOGIN);
                        completeAuthenticated(conn, authFuture);
                    }, PluginExecutors.safeDbExecutor(plugin.getPlatformAdapter())).exceptionally(ex -> {
                        logInternalDialogFailure("Login", username, ex);
                        showLoginFlow(conn, uuid, username, ip, currentPlayer, connectionToken, activeLimiter, authFuture,
                                "Login failed due to internal error. Please try again.", true);
                        return null;
                    });
                },
                () -> showForgotPasswordFlow(conn, uuid, username, ip, playerRef.get(), connectionToken, activeLimiter, authFuture, null),
                () -> disconnectOnUserChoice(conn, authFuture)
        );
        conn.getAudience().showDialog(dialog);
    }

    private void showForgotPasswordFlow(
            PlayerConfigurationConnection conn,
            UUID uuid,
            String username,
            String ip,
            AuthPlayer dbPlayer,
            UUID connectionToken,
            PendingConfigLimiter activeLimiter,
            CompletableFuture<Outcome> authFuture,
            String errorMessage
    ) {
        if (!conn.isConnected() || authFuture.isDone()) {
            return;
        }
        var dialog = renderer.createForgotPasswordDialog(
                username,
                errorMessage,
                (rawCode, newPassword, repeatPassword) -> {
                    if (!activeLimiter.tryAcquireSubmit(connectionToken)) {
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                "Please wait a second before submitting again.");
                        return;
                    }
                    if (plugin.getPasswordResetRepository() == null || plugin.getResetCodeGuard() == null) {
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                "Password reset service is not available.");
                        return;
                    }
                    long lockedSec = plugin.getResetCodeGuard().getRemainingLockoutSeconds(username);
                    if (lockedSec > 0L) {
                        disconnectWithLock(conn, authFuture, "Too many invalid password reset code attempts.", lockedSec);
                        return;
                    }
                    if (rawCode.isBlank()) {
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                "Reset code cannot be empty.");
                        return;
                    }
                    if (!newPassword.equals(repeatPassword)) {
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                "Password confirmation does not match!");
                        return;
                    }
                    Optional<String> validationError = plugin.getAuthService().validateNewPassword(newPassword, username);
                    if (validationError.isPresent()) {
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                validationError.get());
                        return;
                    }

                    plugin.getPasswordResetRepository().consumeValidCode(uuid, rawCode).thenAcceptAsync(validCode -> {
                        if (!validCode) {
                            UsernameLockoutGuard.FailureOutcome outcome = plugin.getResetCodeGuard().recordFailure(username);
                            if (plugin.getActivityLogService() != null) {
                                plugin.getActivityLogService().log(
                                        ActivityEventType.RESET_CODE_FAIL_ATTEMPT,
                                        uuid,
                                        username,
                                        null,
                                        null,
                                        ip,
                                        "Attempt " + outcome.attemptsInCycle() + "/" + outcome.maxAttempts()
                                );
                                if (outcome.triggeredKick()) {
                                    plugin.getActivityLogService().log(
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
                                closeAndDisconnect(conn, MM.deserialize(
                                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                                + "<red>Too many invalid password reset code attempts (" + outcome.attemptsInCycle()
                                                + "/" + outcome.maxAttempts() + ").</red><newline>"
                                                + "<gray>Locked for <yellow>" + lockText + "</yellow>. Please try again later.</gray>"
                                ));
                                authFuture.complete(Outcome.LOCKED);
                                return;
                            }
                            showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                    "Invalid or expired reset code! Attempts: <yellow>"
                                            + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + "</yellow>.");
                            return;
                        }

                        String newHash = BCrypt.hashpw(newPassword, BCrypt.gensalt(10));
                        plugin.getAuthRepository().updatePassword(uuid, newHash).join();
                        plugin.getAuthRepository().clearSession(uuid).join();
                        plugin.getResetCodeGuard().clearSuccess(username);
                        plugin.getLimboManager().clearFailedAttempts(username);
                        if (plugin.getActivityLogService() != null) {
                            plugin.getActivityLogService().log(
                                    ActivityEventType.RESET_PASSWORD,
                                    uuid,
                                    username,
                                    null,
                                    null,
                                    ip,
                                    "Password reset via Pre-Join Dialog"
                            );
                        }
                        Optional<AuthPlayer> refreshed = plugin.getAuthRepository().findByUuid(uuid).join();
                        showLoginFlow(
                                conn,
                                uuid,
                                username,
                                ip,
                                refreshed.orElse(dbPlayer),
                                connectionToken,
                                activeLimiter,
                                authFuture,
                                "Password reset successful! Please log in with your new password.",
                                false
                        );
                    }, PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())).exceptionally(ex -> {
                        logInternalDialogFailure("PasswordReset", username, ex);
                        showForgotPasswordFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture,
                                "Password reset failed due to internal error. Please try again.");
                        return null;
                    });
                },
                () -> showLoginFlow(conn, uuid, username, ip, dbPlayer, connectionToken, activeLimiter, authFuture, null, false),
                () -> disconnectOnUserChoice(conn, authFuture)
        );
        conn.getAudience().showDialog(dialog);
    }

    private void completeAuthenticated(PlayerConfigurationConnection conn, CompletableFuture<Outcome> authFuture) {
        if (conn.isConnected()) {
            conn.getAudience().closeDialog();
        }
        authFuture.complete(Outcome.AUTHENTICATED);
    }

    private void disconnectOnUserChoice(PlayerConfigurationConnection conn, CompletableFuture<Outcome> authFuture) {
        closeAndDisconnect(conn, MM.deserialize("<red><b>You chose to disconnect from the server.</b></red>"));
        authFuture.complete(Outcome.DISCONNECTED);
    }

    private void disconnectWithLock(
            PlayerConfigurationConnection conn,
            CompletableFuture<Outcome> authFuture,
            String headline,
            long lockedSec
    ) {
        closeAndDisconnect(conn, MM.deserialize(
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                        + "<red>" + headline + "</red><newline>"
                        + "<gray>Locked for <yellow>" + DurationParser.formatDuration(lockedSec) + "</yellow>. Please try again later.</gray>"
        ));
        authFuture.complete(Outcome.LOCKED);
    }

    private void closeAndDisconnect(PlayerConfigurationConnection conn, Component reason) {
        if (!conn.isConnected()) {
            return;
        }
        try {
            conn.getAudience().closeDialog();
        } catch (Throwable ignored) {
        }
        conn.disconnect(reason);
    }

    private void logInternalDialogFailure(String flowName, String username, Throwable ex) {
        Throwable cause = (ex instanceof CompletionException && ex.getCause() != null) ? ex.getCause() : ex;
        plugin.getLogger().log(Level.SEVERE, "[PreJoinDialog] " + flowName + " failed for " + username, cause);
    }

    private PendingConfigLimiter resolveLimiter() {
        int maxGlobal = plugin.getConfig().getInt("settings.cracked.max-pending-config-global", 60);
        int maxPerIp = plugin.getConfig().getInt("settings.cracked.max-pending-config-per-ip", 2);
        PendingConfigLimiter current = this.limiter;
        if (current != null && cachedGlobalLimit == maxGlobal && cachedPerIpLimit == maxPerIp) {
            return current;
        }
        synchronized (this) {
            if (this.limiter != null && cachedGlobalLimit == maxGlobal && cachedPerIpLimit == maxPerIp) {
                return this.limiter;
            }
            PendingConfigLimiter rebuilt = new PendingConfigLimiter(maxGlobal, maxPerIp, SUBMIT_COOLDOWN_MILLIS);
            this.limiter = rebuilt;
            this.cachedGlobalLimit = maxGlobal;
            this.cachedPerIpLimit = maxPerIp;
            return rebuilt;
        }
    }

    private static boolean isModernDialogClientSupported(UUID uuid) {
        if (!Bukkit.getPluginManager().isPluginEnabled("ViaVersion")) {
            return true;
        }
        try {
            Class<?> viaClass = Class.forName("com.viaversion.viaversion.api.Via");
            Object api = viaClass.getMethod("getAPI").invoke(null);
            Method getPlayerVersion = api.getClass().getMethod("getPlayerVersion", UUID.class);
            int protocol = (int) getPlayerVersion.invoke(api, uuid);
            return protocol <= 0 || protocol >= MIN_DIALOG_PROTOCOL_VERSION;
        } catch (Throwable ignored) {
            return true;
        }
    }
}

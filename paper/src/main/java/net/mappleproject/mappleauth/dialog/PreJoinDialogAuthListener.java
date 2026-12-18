package net.mappleproject.mappleauth.dialog;

import com.destroystokyo.paper.event.player.PlayerConnectionCloseEvent;
import com.destroystokyo.paper.profile.PlayerProfile;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.event.connection.configuration.PlayerConnectionInitialConfigureEvent;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.dialog.PreJoinAuthBackend.SessionConfig;
import net.mappleproject.mappleauth.dialog.PreJoinAuthBackend.SubmitOutcome;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.paper.bridge.PaperBridgeListener;
import net.mappleproject.mappleauth.protocol.LoginSession;
import net.mappleproject.mappleauth.protocol.PendingConfigLimiter;
import net.mappleproject.mappleauth.protocol.PendingConfigLimiter.AcquireResult;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.server.PluginDisableEvent;

import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Holds unauthenticated Cracked Java (1.21.6+) clients in Paper's Configuration Phase
 * behind a native Login / Register / Forgot Password dialog before spawning into Play Phase,
 * for both Standalone Paper and Auth-Lobby Proxy-Bridge setups.
 * Falls back safely to Play-phase Virtual Limbo on older clients (< 1.21.6), SJB/Bedrock,
 * disabled dialog mode, or any dialog/RPC display error (never bypassing auth).
 */
public class PreJoinDialogAuthListener implements Listener {

    private static final int MIN_DIALOG_PROTOCOL_VERSION = 771; // Minecraft 1.21.6
    private static final long SUBMIT_COOLDOWN_MILLIS = 1000L;
    private static final MiniMessage MM = MiniMessage.miniMessage();

    public enum FlowOutcome {
        AUTHENTICATED,
        DISCONNECTED,
        LOCKED,
        TIMED_OUT,
        FALLBACK_TO_LIMBO
    }

    @FunctionalInterface
    public interface RegisterSubmit {
        void submit(String password, String confirmPassword, boolean tosAgreed);
    }

    @FunctionalInterface
    public interface ForgotPasswordSubmit {
        void submit(String resetCode, String newPassword, String repeatPassword);
    }

    public interface DialogUiDriver {
        boolean isConnected();

        void showRegisterDialog(
                String username,
                boolean requireTos,
                String errorMessage,
                RegisterSubmit onSubmit,
                Runnable onDisconnect
        );

        void showLoginDialog(
                String username,
                String feedbackMessage,
                boolean feedbackIsError,
                Consumer<String> onSubmit,
                Runnable onForgotPassword,
                Runnable onDisconnect
        );

        void showForgotPasswordDialog(
                String username,
                String errorMessage,
                ForgotPasswordSubmit onSubmit,
                Runnable onBack,
                Runnable onDisconnect
        );

        void closeDialog();

        void disconnect(Component reason);
    }

    /**
     * Tracks active Configuration Phase players so Paper's {@code pause-when-empty-seconds}
     * never suspends {@code tickChildren()} (which drives {@code DIALOG_CLICK_MANAGER.handleQueue})
     * while a player is interacting with a Pre-Join Dialog before entering Play Phase.
     */
    static final class ConfigurePauseHoldTracker {
        private final Set<UUID> activeUuids = ConcurrentHashMap.newKeySet();
        private final Consumer<Boolean> allowPausingSetter;
        private volatile boolean pausingBlocked = false;

        ConfigurePauseHoldTracker(Consumer<Boolean> allowPausingSetter) {
            this.allowPausingSetter = allowPausingSetter;
        }

        synchronized void acquire(UUID uuid) {
            if (uuid == null) {
                return;
            }
            activeUuids.add(uuid);
            if (!pausingBlocked) {
                pausingBlocked = true;
                allowPausingSetter.accept(false);
            }
        }

        synchronized void release(UUID uuid) {
            if (uuid == null) {
                return;
            }
            activeUuids.remove(uuid);
            if (activeUuids.isEmpty() && pausingBlocked) {
                pausingBlocked = false;
                allowPausingSetter.accept(true);
            }
        }

        synchronized void clearAll() {
            activeUuids.clear();
            if (pausingBlocked) {
                pausingBlocked = false;
                allowPausingSetter.accept(true);
            }
        }

        boolean isPausingBlocked() {
            return pausingBlocked;
        }
    }

    private final MappleAuth plugin;
    private final PreJoinDialogRenderer renderer;
    private final PreJoinAuthTicketStore ticketStore;
    private final ConfigurePauseHoldTracker pauseHoldTracker;

    private volatile PendingConfigLimiter limiter;
    private volatile int cachedGlobalLimit = -1;
    private volatile int cachedPerIpLimit = -1;

    public PreJoinDialogAuthListener(MappleAuth plugin, PreJoinAuthTicketStore ticketStore) {
        this.plugin = plugin;
        this.renderer = new PreJoinDialogRenderer(plugin);
        this.ticketStore = ticketStore;
        this.pauseHoldTracker = new ConfigurePauseHoldTracker(allow -> applyServerAllowPausing(plugin, allow));
    }

    private void applyServerAllowPausing(MappleAuth owner, boolean allow) {
        if (owner == null || !owner.isEnabled() || Bukkit.getServer() == null) {
            return;
        }
        Runnable apply = () -> {
            if (!owner.isEnabled()) {
                return;
            }
            try {
                boolean desiredAllow = !pauseHoldTracker.isPausingBlocked();
                Bukkit.getServer().allowPausing(owner, desiredAllow);
            } catch (NoSuchMethodError | UnsupportedOperationException ignored) {
            }
        };
        if (Bukkit.isPrimaryThread()) {
            apply.run();
        } else {
            SchedulerUtil.runGlobal(owner, apply);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInitialConfigure(PlayerConnectionInitialConfigureEvent event) {
        if (plugin.isDatabaseLockdown() || plugin.isProxyGuardOnlyMode()) {
            return;
        }
        if (plugin.isProxyBridgeMode()) {
            PaperBridgeListener.ensureConfigurationChannelRegistered(event.getConnection());
        }
        UUID uuid = event.getConnection().getProfile().getId();
        if (uuid != null && (plugin.isProxyBridgeMode() || isStandaloneDialogEnabled())) {
            pauseHoldTracker.acquire(uuid);
        }
    }

    @EventHandler
    public void onConnectionClose(PlayerConnectionCloseEvent event) {
        pauseHoldTracker.release(event.getPlayerUniqueId());
    }

    @EventHandler
    public void onPluginDisable(PluginDisableEvent event) {
        if (event.getPlugin() == plugin) {
            pauseHoldTracker.clearAll();
        }
    }

    private boolean isStandaloneDialogEnabled() {
        boolean dialogEnabled = plugin.getConfig().getBoolean("settings.cracked.pre-join-dialog.enabled", true);
        String uiMode = plugin.getConfig().getString(
                "settings.cracked.pre-join-dialog.mode",
                plugin.getConfig().getString("settings.cracked.auth-ui-mode", "DIALOG")
        );
        return dialogEnabled && !"LIMBO".equalsIgnoreCase(uiMode);
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onConfigure(AsyncPlayerConnectionConfigureEvent event) {
        PlayerConfigurationConnection conn = event.getConnection();
        PlayerProfile profile = conn.getProfile();
        UUID uuid = profile.getId();
        try {
            if (plugin.isDatabaseLockdown() || plugin.isProxyGuardOnlyMode()) {
                return;
            }
            if (!plugin.isProxyBridgeMode() && !isStandaloneDialogEnabled()) {
                return;
            }

            String username = profile.getName();
            if (uuid == null || username == null || username.isBlank()) {
                return;
            }
            pauseHoldTracker.acquire(uuid);

            // Official & local Floodgate Bedrock players skip Configuration Dialog immediately
            if (uuid.version() == 4 || plugin.isBedrockPlayer(uuid)) {
                return;
            }

            InetSocketAddress clientAddr = conn.getClientAddress();
            LoginSession session = (!plugin.isProxyBridgeMode() && clientAddr != null && plugin.getProtocolListener() != null)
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
            boolean flaggedOfficialHint = session != null && session.isFlaggedCrackedUsingOfficial();

            PreJoinAuthBackend backend = plugin.isProxyBridgeMode()
                    ? new ProxyBridgePreJoinAuthBackend(plugin, plugin.getBridgeListener(), conn)
                    : new StandalonePreJoinAuthBackend(plugin);

            SessionConfig cfg;
            try {
                cfg = backend.loadConfigState(uuid, username, ip, flaggedOfficialHint).join();
            } catch (Throwable ex) {
                plugin.getLogger().warning("[PreJoinDialog] Could not load pre-join state for " + username
                        + " (" + ex.getMessage() + "). Falling back to Play-phase chat login in Limbo.");
                return;
            }

            if (cfg == null || !cfg.eligible()) {
                return;
            }

            if (cfg.lockedRemainingSeconds() > 0L) {
                String headline = (cfg.lockHeadline() != null && !cfg.lockHeadline().isBlank())
                        ? cfg.lockHeadline()
                        : "Too many incorrect password attempts.";
                conn.disconnect(buildLockComponent(headline, cfg.lockedRemainingSeconds()));
                return;
            }

            PendingConfigLimiter activeLimiter = resolveLimiter(cfg.maxPendingGlobal(), cfg.maxPendingPerIp());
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

            DialogUiDriver driver = createPaperDriver(conn);
            CompletableFuture<FlowOutcome> externalFuture = new CompletableFuture<>();
            ScheduledTask disconnectWatcher = SchedulerUtil.runAsyncTimer(plugin, () -> {
                if (!conn.isConnected()) {
                    externalFuture.complete(FlowOutcome.DISCONNECTED);
                }
            }, 2L, 2L);

            try {
                long timeoutMillis = Math.max(15_000L, cfg.dialogTimeoutSeconds() * 1000L);
                FlowOutcome outcome = executeDialogSession(
                        plugin.getLogger(),
                        ticketStore,
                        activeLimiter,
                        backend,
                        driver,
                        uuid,
                        username,
                        ip,
                        cfg,
                        connectionToken,
                        externalFuture,
                        timeoutMillis,
                        () -> {
                            if (!plugin.isProxyBridgeMode() && plugin.getActivityLogService() != null) {
                                plugin.getActivityLogService().log(
                                        ActivityEventType.AUTH_TIMEOUT, uuid, username, null, null, ip,
                                        "Pre-Join Dialog (" + cfg.dialogTimeoutSeconds() + "s)"
                                );
                            }
                            String timeoutMsg = plugin.getConfig().getString("messages.timeout-kick",
                                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                            + "<gray>Authentication timed out ({timeout} seconds).</gray><newline>"
                                            + "<white>Please reconnect and log in promptly.</white>")
                                    .replace("{timeout}", String.valueOf(cfg.dialogTimeoutSeconds()));
                            return MM.deserialize(timeoutMsg);
                        }
                );

                if (outcome == FlowOutcome.FALLBACK_TO_LIMBO) {
                    ticketStore.invalidate(uuid);
                }
            } finally {
                SchedulerUtil.cancel(disconnectWatcher);
                activeLimiter.release(connectionToken);
            }
        } finally {
            pauseHoldTracker.release(uuid);
        }
    }

    public static FlowOutcome executeDialogSession(
            Logger logger,
            PreJoinAuthTicketStore ticketStore,
            PendingConfigLimiter limiter,
            PreJoinAuthBackend backend,
            DialogUiDriver driver,
            UUID uuid,
            String username,
            String ip,
            SessionConfig cfg,
            long timeoutMillis
    ) {
        UUID token = UUID.randomUUID();
        limiter.tryAcquire(token, ip);
        try {
            return executeDialogSession(
                    logger, ticketStore, limiter, backend, driver, uuid, username, ip,
                    cfg, token, new CompletableFuture<>(), timeoutMillis, null
            );
        } finally {
            limiter.release(token);
        }
    }

    private static FlowOutcome executeDialogSession(
            Logger logger,
            PreJoinAuthTicketStore ticketStore,
            PendingConfigLimiter limiter,
            PreJoinAuthBackend backend,
            DialogUiDriver driver,
            UUID uuid,
            String username,
            String ip,
            SessionConfig cfg,
            UUID connectionToken,
            CompletableFuture<FlowOutcome> authFuture,
            long timeoutMillis,
            java.util.function.Supplier<Component> timeoutReasonSupplier
    ) {
        if (cfg == null || !cfg.eligible()) {
            ticketStore.invalidate(uuid);
            return FlowOutcome.FALLBACK_TO_LIMBO;
        }

        DialogFlowRunner runner = new DialogFlowRunner(
                logger, ticketStore, limiter, backend, driver, uuid, username, ip, cfg, connectionToken, authFuture
        );

        try {
            if (cfg.registered()) {
                runner.showLogin(null, false);
            } else {
                runner.showRegister(null);
            }
        } catch (Throwable ex) {
            logger.log(Level.WARNING,
                    "[PreJoinDialog] Failed to display Pre-Join Dialog for " + username
                            + "; falling back safely to Play-phase chat login in Limbo.", ex);
            ticketStore.invalidate(uuid);
            safeCloseDialog(driver);
            return FlowOutcome.FALLBACK_TO_LIMBO;
        }

        try {
            FlowOutcome outcome = authFuture.get(Math.max(1_000L, timeoutMillis), TimeUnit.MILLISECONDS);
            if (outcome == FlowOutcome.FALLBACK_TO_LIMBO) {
                ticketStore.invalidate(uuid);
                safeCloseDialog(driver);
                return FlowOutcome.FALLBACK_TO_LIMBO;
            }
            if (outcome != FlowOutcome.AUTHENTICATED && outcome != FlowOutcome.DISCONNECTED && outcome != FlowOutcome.LOCKED) {
                safeCloseAndDisconnect(driver, MM.deserialize(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                                + "<gray>Authentication cancelled.</gray>"
                ));
            }
            return outcome;
        } catch (TimeoutException te) {
            ticketStore.invalidate(uuid);
            Component timeoutComponent = timeoutReasonSupplier != null
                    ? timeoutReasonSupplier.get()
                    : MM.deserialize("<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                    + "<gray>Authentication timed out.</gray>");
            safeCloseAndDisconnect(driver, timeoutComponent);
            return FlowOutcome.TIMED_OUT;
        } catch (Throwable ex) {
            logger.log(Level.WARNING,
                    "[PreJoinDialog] Dialog wait interrupted for " + username
                            + "; falling back to Play-phase Limbo.", ex);
            ticketStore.invalidate(uuid);
            safeCloseDialog(driver);
            return FlowOutcome.FALLBACK_TO_LIMBO;
        }
    }

    private static final class DialogFlowRunner {
        private final Logger logger;
        private final PreJoinAuthTicketStore ticketStore;
        private final PendingConfigLimiter limiter;
        private final PreJoinAuthBackend backend;
        private final DialogUiDriver driver;
        private final UUID uuid;
        private final String username;
        private final String ip;
        private final SessionConfig cfg;
        private final UUID connectionToken;
        private final CompletableFuture<FlowOutcome> authFuture;

        private DialogFlowRunner(
                Logger logger,
                PreJoinAuthTicketStore ticketStore,
                PendingConfigLimiter limiter,
                PreJoinAuthBackend backend,
                DialogUiDriver driver,
                UUID uuid,
                String username,
                String ip,
                SessionConfig cfg,
                UUID connectionToken,
                CompletableFuture<FlowOutcome> authFuture
        ) {
            this.logger = logger;
            this.ticketStore = ticketStore;
            this.limiter = limiter;
            this.backend = backend;
            this.driver = driver;
            this.uuid = uuid;
            this.username = username;
            this.ip = ip;
            this.cfg = cfg;
            this.connectionToken = connectionToken;
            this.authFuture = authFuture;
        }

        void showRegister(String errorMsg) {
            if (!driver.isConnected() || authFuture.isDone()) {
                return;
            }
            driver.showRegisterDialog(
                    username,
                    cfg.requireTos(),
                    errorMsg,
                    (password, confirm, tosAgreed) -> {
                        if (!limiter.tryAcquireSubmit(connectionToken)) {
                            renderOrFallback(() -> showRegister("Please wait a second before submitting again."));
                            return;
                        }
                        backend.register(uuid, username, ip, password, confirm, tosAgreed, cfg.requireTos())
                                .thenAccept(outcome -> handleSubmitOutcome(outcome, true, false))
                                .exceptionally(ex -> {
                                    logger.log(Level.WARNING, "[PreJoinDialog] Register submit failed for " + username, ex);
                                    renderOrFallback(() -> showRegister("Registration failed. Please try again."));
                                    return null;
                                });
                    },
                    this::disconnectByChoice
            );
        }

        void showLogin(String feedbackMsg, boolean feedbackIsError) {
            if (!driver.isConnected() || authFuture.isDone()) {
                return;
            }
            driver.showLoginDialog(
                    username,
                    feedbackMsg,
                    feedbackIsError,
                    password -> {
                        if (!limiter.tryAcquireSubmit(connectionToken)) {
                            renderOrFallback(() -> showLogin("Please wait a second before submitting again.", true));
                            return;
                        }
                        backend.login(uuid, username, ip, password)
                                .thenAccept(outcome -> handleSubmitOutcome(outcome, false, false))
                                .exceptionally(ex -> {
                                    logger.log(Level.WARNING, "[PreJoinDialog] Login submit failed for " + username, ex);
                                    renderOrFallback(() -> showLogin("Login failed. Please try again.", true));
                                    return null;
                                });
                    },
                    () -> renderOrFallback(() -> showForgotPassword(null)),
                    this::disconnectByChoice
            );
        }

        void showForgotPassword(String errorMsg) {
            if (!driver.isConnected() || authFuture.isDone()) {
                return;
            }
            driver.showForgotPasswordDialog(
                    username,
                    errorMsg,
                    (rawCode, newPassword, repeatPassword) -> {
                        if (!limiter.tryAcquireSubmit(connectionToken)) {
                            renderOrFallback(() -> showForgotPassword("Please wait a second before submitting again."));
                            return;
                        }
                        backend.resetPassword(uuid, username, ip, rawCode, newPassword, repeatPassword)
                                .thenAccept(outcome -> handleSubmitOutcome(outcome, false, true))
                                .exceptionally(ex -> {
                                    logger.log(Level.WARNING, "[PreJoinDialog] Password reset failed for " + username, ex);
                                    renderOrFallback(() -> showForgotPassword("Password reset failed. Please try again."));
                                    return null;
                                });
                    },
                    () -> renderOrFallback(() -> showLogin(null, false)),
                    this::disconnectByChoice
            );
        }

        private void handleSubmitOutcome(SubmitOutcome outcome, boolean wasRegisterScreen, boolean wasForgotScreen) {
            if (outcome == null) {
                fallbackToLimbo("Received empty authentication outcome");
                return;
            }
            switch (outcome.status()) {
                case AUTHENTICATED -> {
                    ticketStore.issue(uuid, ip, outcome.ticketAction() != null
                            ? outcome.ticketAction()
                            : (wasRegisterScreen ? PreJoinAuthTicketStore.AuthAction.REGISTER : PreJoinAuthTicketStore.AuthAction.LOGIN));
                    safeCloseDialog(driver);
                    authFuture.complete(FlowOutcome.AUTHENTICATED);
                }
                case RESET_OK -> renderOrFallback(() -> showLogin(outcome.message(), false));
                case RETRY -> renderOrFallback(() -> {
                    if (wasRegisterScreen) {
                        showRegister(outcome.message());
                    } else if (wasForgotScreen) {
                        showForgotPassword(outcome.message());
                    } else {
                        showLogin(outcome.message(), true);
                    }
                });
                case LOCKED -> {
                    ticketStore.invalidate(uuid);
                    String headline = (outcome.message() != null && !outcome.message().isBlank())
                            ? outcome.message()
                            : "Too many failed attempts.";
                    safeCloseAndDisconnect(driver, buildLockComponent(headline, outcome.lockedSeconds()));
                    authFuture.complete(FlowOutcome.LOCKED);
                }
                case DISCONNECT -> {
                    ticketStore.invalidate(uuid);
                    safeCloseAndDisconnect(driver, MM.deserialize("<red><b>You chose to disconnect from the server.</b></red>"));
                    authFuture.complete(FlowOutcome.DISCONNECTED);
                }
                case FALLBACK_TO_LIMBO -> fallbackToLimbo("Backend requested Limbo fail-safe");
            }
        }

        private void disconnectByChoice() {
            backend.notifyDisconnect(uuid, username, ip);
            ticketStore.invalidate(uuid);
            safeCloseAndDisconnect(driver, MM.deserialize("<red><b>You chose to disconnect from the server.</b></red>"));
            authFuture.complete(FlowOutcome.DISCONNECTED);
        }

        private void renderOrFallback(Runnable renderStep) {
            try {
                renderStep.run();
            } catch (Throwable ex) {
                logger.log(Level.WARNING, "[PreJoinDialog] Could not render dialog for " + username
                        + "; falling back safely to Play-phase chat login in Limbo.", ex);
                fallbackToLimbo(ex.getMessage());
            }
        }

        private void fallbackToLimbo(String reason) {
            ticketStore.invalidate(uuid);
            safeCloseDialog(driver);
            authFuture.complete(FlowOutcome.FALLBACK_TO_LIMBO);
        }
    }

    private DialogUiDriver createPaperDriver(PlayerConfigurationConnection conn) {
        return new DialogUiDriver() {
            @Override
            public boolean isConnected() {
                return conn.isConnected();
            }

            @Override
            public void showRegisterDialog(
                    String username,
                    boolean requireTos,
                    String errorMessage,
                    RegisterSubmit onSubmit,
                    Runnable onDisconnect
            ) {
                var dialog = renderer.createRegisterDialog(
                        username,
                        requireTos,
                        errorMessage,
                        onSubmit::submit,
                        onDisconnect
                );
                conn.getAudience().showDialog(dialog);
            }

            @Override
            public void showLoginDialog(
                    String username,
                    String feedbackMessage,
                    boolean feedbackIsError,
                    Consumer<String> onSubmit,
                    Runnable onForgotPassword,
                    Runnable onDisconnect
            ) {
                var dialog = renderer.createLoginDialog(
                        username,
                        feedbackMessage,
                        feedbackIsError,
                        onSubmit::accept,
                        onForgotPassword,
                        onDisconnect
                );
                conn.getAudience().showDialog(dialog);
            }

            @Override
            public void showForgotPasswordDialog(
                    String username,
                    String errorMessage,
                    ForgotPasswordSubmit onSubmit,
                    Runnable onBack,
                    Runnable onDisconnect
            ) {
                var dialog = renderer.createForgotPasswordDialog(
                        username,
                        errorMessage,
                        onSubmit::submit,
                        onBack,
                        onDisconnect
                );
                conn.getAudience().showDialog(dialog);
            }

            @Override
            public void closeDialog() {
                if (conn.isConnected()) {
                    conn.getAudience().closeDialog();
                }
            }

            @Override
            public void disconnect(Component reason) {
                if (conn.isConnected()) {
                    conn.disconnect(reason);
                }
            }
        };
    }

    private static Component buildLockComponent(String headline, long lockedSec) {
        return MM.deserialize(
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>"
                        + "<red>" + headline + "</red><newline>"
                        + "<gray>Locked for <yellow>" + DurationParser.formatDuration(Math.max(1L, lockedSec))
                        + "</yellow>. Please try again later.</gray>"
        );
    }

    private static void safeCloseDialog(DialogUiDriver driver) {
        try {
            if (driver.isConnected()) {
                driver.closeDialog();
            }
        } catch (Throwable ignored) {
        }
    }

    private static void safeCloseAndDisconnect(DialogUiDriver driver, Component reason) {
        if (!driver.isConnected()) {
            return;
        }
        safeCloseDialog(driver);
        driver.disconnect(reason);
    }

    private PendingConfigLimiter resolveLimiter(int maxGlobal, int maxPerIp) {
        int safeGlobal = Math.max(1, maxGlobal);
        int safePerIp = Math.max(1, maxPerIp);
        PendingConfigLimiter current = this.limiter;
        if (current != null && cachedGlobalLimit == safeGlobal && cachedPerIpLimit == safePerIp) {
            return current;
        }
        synchronized (this) {
            if (this.limiter != null && cachedGlobalLimit == safeGlobal && cachedPerIpLimit == safePerIp) {
                return this.limiter;
            }
            PendingConfigLimiter rebuilt = new PendingConfigLimiter(safeGlobal, safePerIp, SUBMIT_COOLDOWN_MILLIS);
            this.limiter = rebuilt;
            this.cachedGlobalLimit = safeGlobal;
            this.cachedPerIpLimit = safePerIp;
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

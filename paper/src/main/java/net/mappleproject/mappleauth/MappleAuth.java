package net.mappleproject.mappleauth;

import io.papermc.paper.command.brigadier.Commands;
import io.papermc.paper.plugin.lifecycle.event.types.LifecycleEvents;
import net.mappleproject.mappleauth.command.AdminAuthCommand;
import net.mappleproject.mappleauth.command.MemberAuthCommand;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.bridge.HmacSigner;
import net.mappleproject.mappleauth.common.platform.ConfigTemplateInstaller;
import net.mappleproject.mappleauth.common.platform.ConfigTemplateInstaller.EnvironmentProfile;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.compat.ServerCompatibilityChecker;
import net.mappleproject.mappleauth.database.ActivityLogRepository;
import net.mappleproject.mappleauth.database.AltRepository;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.database.MojangCacheRepository;
import net.mappleproject.mappleauth.database.PasswordResetRepository;
import net.mappleproject.mappleauth.dialog.AuthDialogRenderer;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore;
import net.mappleproject.mappleauth.dialog.PreJoinDialogAuthListener;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.limbo.AuthLimboListener;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.listener.PlayerJoinListener;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.paper.PaperAuthSessionGateway;
import net.mappleproject.mappleauth.paper.PaperPlatformAdapter;
import net.mappleproject.mappleauth.paper.PaperPlatformPlayer;
import net.mappleproject.mappleauth.paper.bridge.PaperBridgeListener;
import net.mappleproject.mappleauth.paper.config.PaperEnvironmentDetector;
import net.mappleproject.mappleauth.paper.config.PaperEnvironmentDetector.EnvironmentDiagnostics;
import net.mappleproject.mappleauth.paper.metrics.BackendMetricsProvider;
import net.mappleproject.mappleauth.paper.security.ProxyGuardService;
import net.mappleproject.mappleauth.protocol.ProtocolAuthHook;
import net.mappleproject.mappleauth.protocol.ProtocolLibRegistrar;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.service.ResetCodeGuard;
import net.mappleproject.mappleauth.service.UpdateCheckerService;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.Log4jSensitiveCommandFilter;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.PermissionNodes;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import net.mappleproject.mappleauth.util.StartupBannerFormatter;
import org.bstats.bukkit.Metrics;
import org.bstats.charts.AdvancedPie;
import org.bstats.charts.SimplePie;
import org.bstats.charts.SingleLineChart;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.server.ServerLoadEvent;
import org.bukkit.plugin.java.JavaPlugin;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Level;

public final class MappleAuth extends JavaPlugin {

    static {
        // Prefer IPv4 routes so Mojang API requests never stall on broken IPv6 stacks
        System.setProperty("java.net.preferIPv4Addresses", "true");
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private static final int BSTATS_PLUGIN_ID = 36061;
    private static MappleAuth instance;

    private PlatformAdapter platformAdapter;
    private DatabaseManager databaseManager;
    private AuthRepository authRepository;
    private MojangCacheRepository mojangCacheRepository;
    private BedrockSyncRepository bedrockSyncRepository;
    private AltRepository altRepository;
    private ActivityLogRepository activityLogRepository;
    private PasswordResetRepository passwordResetRepository;
    private MojangService mojangService;
    private FloodgateService floodgateService;
    private BedrockSyncService bedrockSyncService;
    private AltDetectionService altDetectionService;
    private ActivityLogService activityLogService;
    private ResetCodeGuard resetCodeGuard;
    private AuthLimboManager limboManager;
    private AuthService authService;
    private AuthDialogRenderer dialogRenderer;
    private PreJoinAuthTicketStore preJoinAuthTicketStore;
    private ProtocolAuthHook protocolListener;
    private PaperBridgeListener bridgeListener;
    private ProxyGuardService proxyGuardService;
    private PluginExecutors executors;
    private Metrics metrics;
    private Log4jSensitiveCommandFilter logFilter;
    private UpdateCheckerService updateChecker;
    private volatile boolean proxyBridgeMode = false;
    private volatile boolean proxyGuardOnlyMode = false;
    private volatile boolean bridgeLockdown = false;

    public static MappleAuth getInstance() {
        return instance;
    }

    @Override
    public void onLoad() {
        instance = this;
    }

    @Override
    public void onEnable() {
        if (!ServerCompatibilityChecker.isJavaSupported()) {
            getLogger().severe("MappleAuth requires Java 21 or newer! Detected Java " + Runtime.version().feature() + ". Disabling...");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }
        if (!ServerCompatibilityChecker.isServerCompatible()) {
            getLogger().severe("Unsupported server software/version detected (" + getServer().getName() + " " + getServer().getVersion() + ").");
            getLogger().severe("MappleAuth requires Paper, Purpur, or Folia 1.21.6+. Disabling...");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        Path serverRoot = Paths.get("").toAbsolutePath();
        EnvironmentDiagnostics diagnostics = PaperEnvironmentDetector.inspectEnvironment(serverRoot);
        EnvironmentProfile detectedProfile = diagnostics.profile();
        installConfigIfMissing(detectedProfile);
        reloadConfig();

        boolean hasBridgeSection = getConfig().isConfigurationSection("proxy.auth-lobby")
                || getConfig().isConfigurationSection("proxy.bridge");
        if (detectedProfile == EnvironmentProfile.PAPER_BRIDGE && !hasBridgeSection) {
            migrateLegacyStandaloneConfigToBridge();
        }
        boolean configuredAuthLobby = getConfig().getBoolean("proxy.auth-lobby.enabled",
                getConfig().getBoolean("proxy.bridge.enabled", false));
        boolean configuredProxyGuard = getConfig().getBoolean("proxy.proxy-guard.enabled", false);
        EnvironmentProfile activeProfile = (configuredAuthLobby || configuredProxyGuard || diagnostics.isProxyForwardingEnabled())
                && hasAnyProxySection()
                ? EnvironmentProfile.PAPER_BRIDGE
                : EnvironmentProfile.STANDALONE;
        syncConfigDefaults(activeProfile);
        reloadConfig();

        int configuredBcrypt = getConfig().getInt("settings.performance.bcrypt-threads", 0);
        this.executors = new PluginExecutors(false, configuredBcrypt);
        this.platformAdapter = new PaperPlatformAdapter(this);
        this.floodgateService = new FloodgateService(platformAdapter);
        this.logFilter = Log4jSensitiveCommandFilter.install();
        ChatUI.setBedrockUuidResolver(this::isBedrockPlayer);

        if (diagnostics.velocitySecretMissing()) {
            StartupBannerFormatter.logVelocitySecretWarning(getLogger());
        }

        String platform = ServerCompatibilityChecker.detectPlatform();
        this.proxyBridgeMode = getConfig().getBoolean("proxy.auth-lobby.enabled",
                getConfig().getBoolean("proxy.bridge.enabled", false));
        this.proxyGuardOnlyMode = false;
        this.bridgeLockdown = false;
        boolean proxyGuardEnabled = getConfig().getBoolean("proxy.proxy-guard.enabled", false);
        boolean bungeeForwardingOnly = diagnostics.bungeeEnabled() && !diagnostics.velocityEnabled();

        if (this.proxyBridgeMode) {
            initializeMetrics();
            initializeUpdateChecker("Auth-Lobby");
            initializeBridgeMode(platform, proxyGuardEnabled, bungeeForwardingOnly);
            return;
        }

        if (proxyGuardEnabled && diagnostics.isProxyForwardingEnabled()) {
            this.proxyGuardOnlyMode = true;
            initializeMetrics();
            initializeUpdateChecker("ProxyGuard-Only");
            initializeProxyGuardOnlyMode(platform, bungeeForwardingOnly);
            return;
        }

        if (diagnostics.isProxyForwardingEnabled()) {
            getLogger().warning("[Auth-Lobby] Proxy forwarding is enabled in paper-global.yml/spigot.yml, but proxy.auth-lobby.enabled and proxy.proxy-guard.enabled are false in config.yml.");
            getLogger().warning("[Auth-Lobby] Set proxy.auth-lobby.enabled: true for Auth/Lobby backends, or proxy.proxy-guard.enabled: true on gameplay backends.");
        }

        if (!Bukkit.getPluginManager().isPluginEnabled("ProtocolLib")) {
            getLogger().severe("ProtocolLib is required in Standalone Paper mode! Install ProtocolLib or enable proxy.auth-lobby/proxy-guard behind a Proxy. Disabling...");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        initializeMetrics();
        initializeUpdateChecker("Standalone");
        initializeStandaloneMode(platform, proxyGuardEnabled, bungeeForwardingOnly);
    }

    private void initializeUpdateChecker(String nodeLabel) {
        if (!UpdateCheckerService.isEnabled(platformAdapter.getConfig())) {
            return;
        }
        String version = getPluginMeta().getVersion();
        this.updateChecker = new UpdateCheckerService(
                version,
                nodeLabel,
                UpdateCheckerService.resolveCheckIntervalMillis(platformAdapter.getConfig())
        );
        getServer().getPluginManager().registerEvents(new Listener() {
            @EventHandler
            public void onServerLoad(ServerLoadEvent event) {
                if (updateChecker != null) {
                    updateChecker.markStartupCompleted(
                            res -> StartupBannerFormatter.logUpdateCheckResult(getLogger(), res)
                    );
                }
            }
        }, this);
        this.updateChecker.startWithAdapter(platformAdapter);
    }

    public void notifyAdminIfUpdateAvailable(Player player) {
        UpdateCheckerService checker = this.updateChecker;
        if (checker == null || player == null || !player.isOnline()) {
            return;
        }
        if (!UpdateCheckerService.isEnabled(platformAdapter.getConfig())
                || !UpdateCheckerService.isNotifyAdminsEnabled(platformAdapter.getConfig())) {
            return;
        }
        if (!player.isOp() && !PermissionNodes.hasHierarchicalPermission(
                player::hasPermission, PermissionNodes.ADMIN_UPDATE_NOTIFY)) {
            return;
        }
        checker.getAvailableUpdate().ifPresent(result -> {
            if (checker.tryAcquireNotifyCooldown(player.getUniqueId())) {
                SchedulerUtil.runEntityDelayed(this, player, () -> {
                    if (player.isOnline()) {
                        PaperChatUI.sendUpdateNotification(player, result, checker.getNodeLabel());
                    }
                }, 20L);
            }
        });
    }

    private boolean hasAnyProxySection() {
        return getConfig().isConfigurationSection("proxy.auth-lobby")
                || getConfig().isConfigurationSection("proxy.bridge")
                || getConfig().isConfigurationSection("proxy.proxy-guard");
    }

    private void initializeMetrics() {
        try {
            BackendMetricsProvider provider = new BackendMetricsProvider(
                    () -> proxyBridgeMode,
                    () -> proxyGuardOnlyMode,
                    this::isDatabaseLockdown,
                    () -> databaseManager != null
                            ? databaseManager.getDatabaseType().name()
                            : getConfig().getString("database.type", "SQLITE"),
                    () -> (proxyGuardService != null && proxyGuardService.getPolicy().isEnabled())
                            ? proxyGuardService.getPolicy().getMode().name().toLowerCase(Locale.ROOT)
                            : null,
                    () -> floodgateService != null && floodgateService.isSjbAvailable(),
                    () -> getConfig().getString("settings.bedrock.sjb-mode", "OFFICIAL"),
                    () -> authRepository != null ? authRepository.countAccountTypesBlocking() : Map.of(),
                    System::currentTimeMillis,
                    BackendMetricsProvider.DEFAULT_CACHE_TTL_MILLIS
            );
            Metrics bstats = new Metrics(this, BSTATS_PLUGIN_ID);
            bstats.addCustomChart(new SimplePie("database_type", provider::getDatabaseType));
            bstats.addCustomChart(new SimplePie("proxy_guard", provider::getProxyGuardStatus));
            bstats.addCustomChart(new SimplePie("sjb_mode", provider::getSjbMode));
            bstats.addCustomChart(new SingleLineChart("registered_players", provider::getRegisteredPlayersCount));
            bstats.addCustomChart(new AdvancedPie("registered_account_types", provider::getRegisteredAccountTypes));
            this.metrics = bstats;
        } catch (Throwable t) {
            getLogger().log(Level.WARNING, "Failed initializing bStats Metrics", t);
        }
    }

    private void installConfigIfMissing(EnvironmentProfile detectedProfile) {
        try {
            ConfigTemplateInstaller.installIfMissing(getDataFolder().toPath(), detectedProfile, getClassLoader());
        } catch (Exception e) {
            getLogger().log(Level.SEVERE, "Failed installing default configuration template for profile " + detectedProfile, e);
        }
    }

    private void syncConfigDefaults(EnvironmentProfile activeProfile) {
        try {
            if (ConfigTemplateInstaller.syncMissingDefaults(getDataFolder().toPath(), activeProfile, getClassLoader())) {
                getLogger().info("[Config] Added missing default configuration keys to config.yml.");
            }
        } catch (Exception e) {
            getLogger().log(Level.WARNING, "[Config] Failed syncing missing default configuration keys", e);
        }
    }

    private void migrateLegacyStandaloneConfigToBridge() {
        try {
            Path backupPath = ConfigTemplateInstaller.backupAndReplaceWithProfile(
                    getDataFolder().toPath(),
                    EnvironmentProfile.PAPER_BRIDGE,
                    "config-standalone-old.yml",
                    getClassLoader()
            );
            reloadConfig();
            getLogger().warning("[Auto-Migrate] Proxy forwarding is enabled, and existing config.yml was a Standalone config.");
            getLogger().warning("[Auto-Migrate] Backed up old config.yml to " + backupPath.getFileName() + " and installed config-auth-lobby.yml.");
        } catch (Exception e) {
            getLogger().log(Level.SEVERE, "[Auto-Migrate] Failed migrating Standalone config.yml to config-auth-lobby.yml", e);
        }
    }

    private void initializeBridgeMode(String platform, boolean proxyGuardEnabled, boolean bungeeForwardingOnly) {
        String secret = getConfig().getString("proxy.auth-lobby.shared-secret", "");
        if (secret == null || secret.isBlank()) {
            secret = getConfig().getString("proxy.bridge.shared-secret", "");
        }
        if (proxyGuardEnabled) {
            this.proxyGuardService = new ProxyGuardService(this, bungeeForwardingOnly);
            this.proxyGuardService.register();
        }
        if (!HmacSigner.isValidSecret(secret)) {
            this.bridgeLockdown = true;
            getLogger().severe("[Auth-Lobby] FAIL: proxy.auth-lobby.enabled is true, but shared-secret is empty or shorter than 32 characters.");
            getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
            registerLifecycleCommands();
            schedulePostStartupBridgeLockdownBanner();
            StartupBannerFormatter.logStartupBanner(
                    getLogger(),
                    getPluginMeta().getVersion(),
                    platform + " (MC " + getServer().getMinecraftVersion() + ")",
                    "PAPER AUTH-LOBBY",
                    List.of("Auth-Lobby Secret: MISSING / INVALID", "ProxyGuard: " + formatProxyGuardStatus()),
                    false
            );
            return;
        }

        long maxSkew = getConfig().getLong("proxy.auth-lobby.max-clock-skew-seconds",
                getConfig().getLong("proxy.bridge.max-clock-skew-seconds", 30L));
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.preJoinAuthTicketStore = new PreJoinAuthTicketStore();
        this.limboManager = new AuthLimboManager(this);
        this.bridgeListener = new PaperBridgeListener(this, secret, maxSkew);

        getServer().getMessenger().registerIncomingPluginChannel(this, BridgeConstants.CHANNEL, this.bridgeListener);
        getServer().getMessenger().registerOutgoingPluginChannel(this, BridgeConstants.CHANNEL);

        getServer().getPluginManager().registerEvents(new PreJoinDialogAuthListener(this, this.preJoinAuthTicketStore), this);
        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);
        if (Bukkit.getPluginManager().isPluginEnabled("ProtocolLib")) {
            this.protocolListener = ProtocolLibRegistrar.registerBridgeLimboHook(this);
        }
        registerLifecycleCommands();

        StartupBannerFormatter.logStartupBanner(
                getLogger(),
                getPluginMeta().getVersion(),
                platform + " (MC " + getServer().getMinecraftVersion() + ")",
                "PAPER AUTH-LOBBY",
                List.of(
                        "Auth-Lobby Sync: ACTIVE (Dialog + Limbo)",
                        "ProtocolLib Inv Guard: " + (protocolListener != null ? "ENABLED" : "Not installed (Optional)"),
                        "ProxyGuard: " + formatProxyGuardStatus()
                ),
                true
        );
    }

    private void initializeProxyGuardOnlyMode(String platform, boolean bungeeForwardingOnly) {
        this.proxyGuardService = new ProxyGuardService(this, bungeeForwardingOnly);
        this.proxyGuardService.register();
        registerLifecycleCommands();
        StartupBannerFormatter.logStartupBanner(
                getLogger(),
                getPluginMeta().getVersion(),
                platform + " (MC " + getServer().getMinecraftVersion() + ")",
                "PAPER PROXYGUARD-ONLY",
                List.of(
                        "Auth-Lobby Sync: DISABLED (Gameplay backend)",
                        "ProxyGuard: " + formatProxyGuardStatus()
                ),
                true
        );
    }

    private void initializeStandaloneMode(String platform, boolean proxyGuardEnabled, boolean bungeeForwardingOnly) {
        this.databaseManager = new DatabaseManager(platformAdapter);
        this.databaseManager.initialize();

        if (this.databaseManager.isLockdownMode()) {
            this.protocolListener = ProtocolLibRegistrar.register(this);
            getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
            registerLifecycleCommands();
            schedulePostStartupLockdownBanner();
            StartupBannerFormatter.logStartupBanner(
                    getLogger(),
                    getPluginMeta().getVersion(),
                    platform + " (MC " + getServer().getMinecraftVersion() + ")",
                    "PAPER STANDALONE",
                    List.of("Database: LOCKDOWN (Check configuration)"),
                    false
            );
            return;
        }

        this.authRepository = new AuthRepository(platformAdapter, databaseManager);
        this.mojangCacheRepository = new MojangCacheRepository(platformAdapter, databaseManager);
        this.bedrockSyncRepository = new BedrockSyncRepository(platformAdapter, databaseManager);
        this.altRepository = new AltRepository(platformAdapter, databaseManager);
        this.activityLogRepository = new ActivityLogRepository(platformAdapter, databaseManager);
        this.passwordResetRepository = new PasswordResetRepository(platformAdapter, databaseManager);

        this.mojangService = new MojangService(platformAdapter, mojangCacheRepository);
        if (this.floodgateService == null) {
            this.floodgateService = new FloodgateService(platformAdapter);
        }
        this.activityLogService = new ActivityLogService(platformAdapter, activityLogRepository);
        this.resetCodeGuard = new ResetCodeGuard();
        if (this.floodgateService.isSjbAvailable()) {
            this.bedrockSyncService = new BedrockSyncService(platformAdapter, bedrockSyncRepository, authRepository, floodgateService);
            this.bedrockSyncService.setActivityLogService(this.activityLogService);
        } else {
            this.bedrockSyncService = null;
        }
        this.altDetectionService = new AltDetectionService(platformAdapter, altRepository, bedrockSyncService);
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.preJoinAuthTicketStore = new PreJoinAuthTicketStore();
        this.limboManager = new AuthLimboManager(this);
        this.authService = new AuthService(platformAdapter, authRepository, new PaperAuthSessionGateway(this, limboManager));
        this.authService.setActivityLogService(this.activityLogService);
        this.authService.setPasswordResetSupport(this.passwordResetRepository, this.resetCodeGuard);

        this.protocolListener = ProtocolLibRegistrar.register(this);
        if (proxyGuardEnabled) {
            this.proxyGuardService = new ProxyGuardService(this, bungeeForwardingOnly);
            this.proxyGuardService.register();
        }

        getServer().getPluginManager().registerEvents(new PreJoinDialogAuthListener(this, preJoinAuthTicketStore), this);
        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);
        registerLifecycleCommands();

        StartupBannerFormatter.logStartupBanner(
                getLogger(),
                getPluginMeta().getVersion(),
                platform + " (MC " + getServer().getMinecraftVersion() + ")",
                "PAPER STANDALONE",
                List.of(
                        "Storage: " + databaseManager.getDatabaseType().name(),
                        "Floodgate / SJB: " + (floodgateService.isSjbAvailable() ? "ENABLED" : "Java-only"),
                        "ProxyGuard: " + formatProxyGuardStatus()
                ),
                true
        );
    }

    private String formatProxyGuardStatus() {
        if (proxyGuardService == null || !proxyGuardService.getPolicy().isEnabled()) {
            return "DISABLED";
        }
        return "ACTIVE (" + proxyGuardService.getPolicy().getMode().name() + ")";
    }

    private void registerLifecycleCommands() {
        MemberAuthCommand memberHandler = new MemberAuthCommand(this);
        AdminAuthCommand adminHandler = new AdminAuthCommand(this);

        getLifecycleManager().registerEventHandler(LifecycleEvents.COMMANDS, event -> {
            Commands commands = event.registrar();
            commands.register("mappleauth", "MappleAuth player authentication commands", List.of("mauth"), memberHandler.forCommand("mappleauth"));
            commands.register("login", "Log in to your MappleAuth account", List.of("l"), memberHandler.forCommand("login"));
            commands.register("register", "Register a new MappleAuth account", List.of("reg"), memberHandler.forCommand("register"));
            commands.register("logout", "Log out and terminate active auto-login session", List.of(), memberHandler.forCommand("logout"));
            commands.register("changepassword", "Change account password", List.of("changepw"), memberHandler.forCommand("changepassword"));
            commands.register("resetpassword", "Reset forgotten password using a temporary code", List.of("resetpw"), memberHandler.forCommand("resetpassword"));
            commands.register("sync", "Synchronize Bedrock and Java accounts", List.of(), memberHandler.forCommand("sync"));
            commands.register("mappleauthadmin", "MappleAuth administrator management commands", List.of("mauthadmin", "authadmin"), adminHandler);
        });
    }

    @Override
    public void onDisable() {
        getLogger().info("Disabling MappleAuth...");

        if (proxyGuardService != null) {
            proxyGuardService.shutdown();
        }

        if (limboManager != null) {
            limboManager.releaseAllOnShutdown();
        }

        if (updateChecker != null) {
            updateChecker.shutdown();
            updateChecker = null;
        }

        if (bridgeListener != null) {
            getServer().getMessenger().unregisterIncomingPluginChannel(this, BridgeConstants.CHANNEL, bridgeListener);
            getServer().getMessenger().unregisterOutgoingPluginChannel(this, BridgeConstants.CHANNEL);
        }

        if (protocolListener != null) {
            protocolListener.shutdown();
        }

        if (bedrockSyncService != null) {
            bedrockSyncService.unregisterFloodgateHook();
        }

        if (activityLogService != null) {
            activityLogService.flushAndShutdown();
        }

        if (databaseManager != null) {
            databaseManager.close();
        }

        if (executors != null) {
            executors.shutdown();
        }

        if (metrics != null) {
            try {
                metrics.shutdown();
            } catch (Throwable ignored) {
            }
        }

        if (logFilter != null) {
            logFilter.deactivate();
            logFilter = null;
        }

        ChatUI.setBedrockUuidResolver(null);
        instance = null;
        getLogger().info("MappleAuth disabled.");
    }

    public boolean isProxyBridgeMode() {
        return proxyBridgeMode;
    }

    public boolean isProxyGuardOnlyMode() {
        return proxyGuardOnlyMode;
    }

    public boolean isBedrockPlayer(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        if (FloodgateService.isFloodgateUuidFormat(uuid)) {
            return true;
        }
        if (floodgateService != null && (floodgateService.isBedrockPlayer(uuid) || floodgateService.isFloodgateId(uuid))) {
            return true;
        }
        if (bedrockSyncService != null && bedrockSyncService.hasPendingSession(uuid)) {
            return true;
        }
        return bridgeListener != null && bridgeListener.isBedrockSession(uuid);
    }

    public boolean isBridgeLockdown() {
        return bridgeLockdown;
    }

    public boolean isDatabaseLockdown() {
        return (databaseManager != null && databaseManager.isLockdownMode()) || bridgeLockdown;
    }

    public String getServiceUnavailableMessage() {
        return getConfig().getString("messages.service-unavailable",
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<gray>The authentication service is temporarily unavailable.</gray><newline>" +
                "<white>Please wait a moment and try reconnecting.</white>");
    }

    private void schedulePostStartupLockdownBanner() {
        boolean unconfigured = databaseManager != null && databaseManager.isLockdownUnconfigured();
        SchedulerUtil.runGlobalDelayed(this, () -> {
            if (unconfigured) {
                getLogger().severe("MySQL database is enabled in config.yml, but connection settings are empty/default.");
                getLogger().severe("Misconfigured? Check our official wiki for MySQL setup, or switch database.type to SQLITE in config.yml.");
                getLogger().severe("Fail-closed lockdown is active: player logins are blocked until database settings are fixed.");
            } else {
                getLogger().severe("MySQL database failed to connect during startup.");
                getLogger().severe("Misconfigured or offline? Check our official wiki, verify your MySQL settings, or switch database.type to SQLITE.");
                getLogger().severe("Fail-closed lockdown is active: player logins are blocked until the database is reachable.");
            }
        }, 1L);
    }

    private void schedulePostStartupBridgeLockdownBanner() {
        SchedulerUtil.runGlobalDelayed(this, () -> {
            getLogger().severe("Auth-Lobby mode is enabled, but proxy.auth-lobby.shared-secret is missing or shorter than 32 characters.");
            getLogger().severe("Copy the exact shared-secret from your Proxy's plugins/MappleAuth/config.yml into this backend config.yml.");
            getLogger().severe("Fail-closed lockdown is active: player logins are blocked until the shared-secret matches.");
        }, 1L);
    }

    public DatabaseManager getDatabaseManager() {
        return databaseManager;
    }

    public AuthRepository getAuthRepository() {
        return authRepository;
    }

    public MojangCacheRepository getMojangCacheRepository() {
        return mojangCacheRepository;
    }

    public BedrockSyncRepository getBedrockSyncRepository() {
        return bedrockSyncRepository;
    }

    public AltRepository getAltRepository() {
        return altRepository;
    }

    public MojangService getMojangService() {
        return mojangService;
    }

    public FloodgateService getFloodgateService() {
        return floodgateService;
    }

    public BedrockSyncService getBedrockSyncService() {
        return bedrockSyncService;
    }

    public AltDetectionService getAltDetectionService() {
        return altDetectionService;
    }

    public ActivityLogService getActivityLogService() {
        return activityLogService;
    }

    public PasswordResetRepository getPasswordResetRepository() {
        return passwordResetRepository;
    }

    public ResetCodeGuard getResetCodeGuard() {
        return resetCodeGuard;
    }

    public ProxyGuardService getProxyGuardService() {
        return proxyGuardService;
    }

    public AuthLimboManager getLimboManager() {
        return limboManager;
    }

    public AuthService getAuthService() {
        return authService;
    }

    public AuthDialogRenderer getDialogRenderer() {
        return dialogRenderer;
    }

    public PreJoinAuthTicketStore getPreJoinAuthTicketStore() {
        return preJoinAuthTicketStore;
    }

    public ProtocolAuthHook getProtocolListener() {
        return protocolListener;
    }

    public PaperBridgeListener getBridgeListener() {
        return bridgeListener;
    }

    public PluginExecutors getExecutors() {
        return executors;
    }

    public PlatformAdapter getPlatformAdapter() {
        return platformAdapter;
    }

    public PlatformPlayer wrapPlayer(Player player) {
        return new PaperPlatformPlayer(this, player);
    }

    public boolean isDebug() {
        return getConfig().getBoolean("settings.debug", getConfig().getBoolean("debug", false));
    }

    public void debug(String message) {
        if (isDebug()) {
            getLogger().info("[Debug] " + message);
        }
    }

    public void debug(String subPrefix, String message) {
        if (isDebug()) {
            getLogger().info("[Debug] [" + subPrefix + "] " + message);
        }
    }
}

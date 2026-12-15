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
import net.mappleproject.mappleauth.dialog.AuthDialogRenderer;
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
import net.mappleproject.mappleauth.protocol.ProtocolAuthHook;
import net.mappleproject.mappleauth.protocol.ProtocolLibRegistrar;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.Log4jSensitiveCommandFilter;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bstats.bukkit.Metrics;
import org.bstats.charts.SimplePie;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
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
    private MojangService mojangService;
    private FloodgateService floodgateService;
    private BedrockSyncService bedrockSyncService;
    private AltDetectionService altDetectionService;
    private ActivityLogService activityLogService;
    private AuthLimboManager limboManager;
    private AuthService authService;
    private AuthDialogRenderer dialogRenderer;
    private ProtocolAuthHook protocolListener;
    private PaperBridgeListener bridgeListener;
    private PluginExecutors executors;
    private Metrics metrics;
    private Log4jSensitiveCommandFilter logFilter;
    private volatile boolean proxyBridgeMode = false;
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
        EnvironmentProfile detectedProfile = PaperEnvironmentDetector.detectProfile(serverRoot);
        installConfigIfMissing(detectedProfile);
        reloadConfig();

        if (detectedProfile == EnvironmentProfile.PAPER_BRIDGE && !getConfig().isConfigurationSection("proxy.bridge")) {
            migrateLegacyStandaloneConfigToBridge();
        }
        syncConfigDefaults(getConfig().getBoolean("proxy.bridge.enabled", false)
                ? EnvironmentProfile.PAPER_BRIDGE
                : EnvironmentProfile.STANDALONE);
        reloadConfig();

        int configuredBcrypt = getConfig().getInt("settings.performance.bcrypt-threads", 0);
        this.executors = new PluginExecutors(false, configuredBcrypt);
        this.platformAdapter = new PaperPlatformAdapter(this);
        this.logFilter = Log4jSensitiveCommandFilter.install();
        ChatUI.setBedrockUuidResolver(this::isBedrockPlayer);

        String platform = ServerCompatibilityChecker.detectPlatform();
        getLogger().info("Initializing MappleAuth on " + platform + " (" + getServer().getMinecraftVersion() + ")...");

        this.proxyBridgeMode = getConfig().getBoolean("proxy.bridge.enabled", false);
        this.bridgeLockdown = false;

        if (this.proxyBridgeMode) {
            initializeMetrics();
            initializeBridgeMode();
            return;
        }

        if (PaperEnvironmentDetector.isProxyForwardingEnabled(serverRoot)) {
            getLogger().warning("[Bridge] Proxy forwarding is enabled in paper-global.yml/spigot.yml, but proxy.bridge.enabled is false in config.yml.");
            getLogger().warning("[Bridge] Enable proxy.bridge.enabled: true and set shared-secret if this server runs behind MappleAuth Proxy.");
        }

        if (!Bukkit.getPluginManager().isPluginEnabled("ProtocolLib")) {
            getLogger().severe("ProtocolLib is required in Standalone Paper mode! Install ProtocolLib or set proxy.bridge.enabled: true behind a Proxy. Disabling...");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        initializeMetrics();
        initializeStandaloneMode();
    }

    private void initializeMetrics() {
        try {
            Metrics bstats = new Metrics(this, BSTATS_PLUGIN_ID);
            bstats.addCustomChart(new SimplePie("backend_mode", () -> proxyBridgeMode ? "Proxy-Bridge" : "Standalone"));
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
                    "config.standalone.bak.yml",
                    getClassLoader()
            );
            reloadConfig();
            getLogger().warning("[Bridge] Proxy forwarding is enabled, and existing config.yml was a legacy Standalone config without 'proxy.bridge'.");
            getLogger().warning("[Bridge] Backed up old config.yml to " + backupPath.getFileName() + " and installed config-paper-bridge.yml.");
        } catch (Exception e) {
            getLogger().log(Level.SEVERE, "[Bridge] Failed migrating legacy Standalone config.yml to Proxy Bridge template", e);
        }
    }

    private void initializeBridgeMode() {
        String secret = getConfig().getString("proxy.bridge.shared-secret", "");
        if (!HmacSigner.isValidSecret(secret)) {
            this.bridgeLockdown = true;
            getLogger().severe("[Bridge] FAIL: proxy.bridge.enabled is true, but proxy.bridge.shared-secret is empty or shorter than 32 characters.");
            getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
            registerLifecycleCommands();
            schedulePostStartupBridgeLockdownBanner();
            return;
        }

        long maxSkew = getConfig().getLong("proxy.bridge.max-clock-skew-seconds", 30L);
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.limboManager = new AuthLimboManager(this);
        this.bridgeListener = new PaperBridgeListener(this, secret, maxSkew);

        getServer().getMessenger().registerIncomingPluginChannel(this, BridgeConstants.CHANNEL, this.bridgeListener);
        getServer().getMessenger().registerOutgoingPluginChannel(this, BridgeConstants.CHANNEL);

        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);
        if (Bukkit.getPluginManager().isPluginEnabled("ProtocolLib")) {
            this.protocolListener = ProtocolLibRegistrar.registerBridgeLimboHook(this);
        }
        registerLifecycleCommands();

        getLogger().info("MappleAuth initialized in Paper Proxy-Bridge mode.");
    }

    private void initializeStandaloneMode() {
        this.databaseManager = new DatabaseManager(platformAdapter);
        this.databaseManager.initialize();

        if (this.databaseManager.isLockdownMode()) {
            this.protocolListener = ProtocolLibRegistrar.register(this);
            getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
            registerLifecycleCommands();
            schedulePostStartupLockdownBanner();
            return;
        }

        this.authRepository = new AuthRepository(platformAdapter, databaseManager);
        this.mojangCacheRepository = new MojangCacheRepository(platformAdapter, databaseManager);
        this.bedrockSyncRepository = new BedrockSyncRepository(platformAdapter, databaseManager);
        this.altRepository = new AltRepository(platformAdapter, databaseManager);
        this.activityLogRepository = new ActivityLogRepository(platformAdapter, databaseManager);

        this.mojangService = new MojangService(platformAdapter, mojangCacheRepository);
        this.floodgateService = new FloodgateService(platformAdapter);
        this.activityLogService = new ActivityLogService(platformAdapter, activityLogRepository);
        if (this.floodgateService.isSjbAvailable()) {
            this.bedrockSyncService = new BedrockSyncService(platformAdapter, bedrockSyncRepository, authRepository, floodgateService);
            this.bedrockSyncService.setActivityLogService(this.activityLogService);
        } else {
            this.bedrockSyncService = null;
            getLogger().info("[SJB] Synchronization Java-Bedrock disabled because Floodgate is not installed.");
        }
        this.altDetectionService = new AltDetectionService(platformAdapter, altRepository, bedrockSyncService);
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.limboManager = new AuthLimboManager(this);
        this.authService = new AuthService(platformAdapter, authRepository, new PaperAuthSessionGateway(this, limboManager));
        this.authService.setActivityLogService(this.activityLogService);

        this.protocolListener = ProtocolLibRegistrar.register(this);

        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);
        if (Bukkit.getPluginManager().isPluginEnabled("ProtocolLib")) {
            this.protocolListener = ProtocolLibRegistrar.registerBridgeLimboHook(this);
        }
        registerLifecycleCommands();

        if (floodgateService.isSjbAvailable()) {
            getLogger().info("MappleAuth enabled (Official, Cracked, Bedrock).");
        } else {
            getLogger().info("MappleAuth enabled (Java-only).");
        }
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
            commands.register("sync", "Synchronize Bedrock and Java accounts", List.of(), memberHandler.forCommand("sync"));
            commands.register("mappleauthadmin", "MappleAuth administrator management commands", List.of("mauthadmin", "authadmin"), adminHandler);
        });
    }

    @Override
    public void onDisable() {
        getLogger().info("Disabling MappleAuth...");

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
            getLogger().severe("Proxy bridge mode is enabled, but proxy.bridge.shared-secret is missing or shorter than 32 characters.");
            getLogger().severe("Copy the exact proxy.bridge.shared-secret from your Proxy's plugins/MappleAuth/config.yml into this backend config.yml.");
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

    public AuthLimboManager getLimboManager() {
        return limboManager;
    }

    public AuthService getAuthService() {
        return authService;
    }

    public AuthDialogRenderer getDialogRenderer() {
        return dialogRenderer;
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

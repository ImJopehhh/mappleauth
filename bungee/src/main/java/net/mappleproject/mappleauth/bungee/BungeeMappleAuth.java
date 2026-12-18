package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.platform.ConfigTemplateInstaller;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.common.platform.YamlPluginConfig;
import net.mappleproject.mappleauth.common.proxy.ProxyBridgeMessenger;
import net.mappleproject.mappleauth.common.proxy.ProxyCommandProcessor;
import net.mappleproject.mappleauth.common.proxy.ProxySessionManager;
import net.mappleproject.mappleauth.database.ActivityLogRepository;
import net.mappleproject.mappleauth.database.AltRepository;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.database.MojangCacheRepository;
import net.mappleproject.mappleauth.database.PasswordResetRepository;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.service.ResetCodeGuard;
import net.mappleproject.mappleauth.service.UpdateCheckerService;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.StartupBannerFormatter;
import net.md_5.bungee.api.ProxyServer;
import net.md_5.bungee.api.config.ServerInfo;
import net.md_5.bungee.api.connection.ProxiedPlayer;
import net.md_5.bungee.api.connection.Server;
import net.md_5.bungee.api.plugin.Plugin;

import java.nio.file.Path;
import java.util.UUID;
import java.util.logging.Logger;

public class BungeeMappleAuth extends Plugin {

    private PluginExecutors executors;
    private DatabaseManager databaseManager;
    private BedrockSyncService bedrockSyncService;
    private ActivityLogService activityLogService;
    private ProxySessionManager sessionManager;
    private BungeePlatformAdapter platformAdapter;
    private BungeeSensitiveCommandFilter logFilter;
    private UpdateCheckerService updateChecker;

    @Override
    public void onEnable() {
        Logger logger = getLogger();
        Path dataDir = getDataFolder().toPath();

        boolean generatedSecret = false;
        try {
            generatedSecret = ConfigTemplateInstaller.installIfMissing(
                    dataDir,
                    ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                    getClass().getClassLoader()
            );
            if (ConfigTemplateInstaller.syncMissingDefaults(
                    dataDir,
                    ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                    getClass().getClassLoader()
            )) {
                logger.info("[Config] Added missing default configuration keys to proxy config.yml.");
            }
        } catch (Exception e) {
            logger.severe("[Config] Failed to install default proxy config.yml: " + e.getMessage());
        }

        PluginConfig config = new YamlPluginConfig(dataDir.resolve("config.yml"));
        if (generatedSecret) {
            String secret = config.getString("proxy.auth-lobby.shared-secret", config.getString("proxy.bridge.shared-secret", ""));
            logger.info("========================================================");
            logger.info("  Generated a new proxy.auth-lobby.shared-secret in config.yml");
            logger.info("  Copy this exact secret to your Auth/Lobby Paper config.yml:");
            logger.info("  " + secret);
            logger.info("========================================================");
        }

        int configuredBcrypt = config.getInt("settings.performance.bcrypt-threads", 0);
        this.executors = new PluginExecutors(true, configuredBcrypt);
        this.platformAdapter = new BungeePlatformAdapter(this, config, executors);

        this.databaseManager = new DatabaseManager(platformAdapter);
        this.databaseManager.initialize();

        boolean bridgeSecretInvalid = BridgeCodec.isBridgeSecretInvalid(config, logger);
        boolean lockdownMode = databaseManager.isLockdownMode() || bridgeSecretInvalid;
        if (lockdownMode) {
            logger.severe("========================================================");
            logger.severe("  MAPPLEAUTH RUNNING IN FAIL-CLOSED LOCKDOWN MODE");
            logger.severe(databaseManager.isLockdownUnconfigured()
                    ? "  MySQL selected, but credentials are not configured in config.yml."
                    : (bridgeSecretInvalid
                        ? "  proxy.bridge.enabled is true, but proxy.bridge.shared-secret is missing or < 32 chars."
                        : "  Database initialization failed. Check database settings above."));
            logger.severe("  All incoming connections will be rejected until resolved.");
            logger.severe("========================================================");
        }

        AuthRepository authRepository = new AuthRepository(platformAdapter, databaseManager);
        MojangCacheRepository mojangCacheRepository = new MojangCacheRepository(platformAdapter, databaseManager);
        BedrockSyncRepository bedrockSyncRepository = new BedrockSyncRepository(platformAdapter, databaseManager);
        AltRepository altRepository = new AltRepository(platformAdapter, databaseManager);
        ActivityLogRepository activityLogRepository = new ActivityLogRepository(platformAdapter, databaseManager);
        PasswordResetRepository passwordResetRepository = new PasswordResetRepository(platformAdapter, databaseManager);

        MojangService mojangService = new MojangService(platformAdapter, mojangCacheRepository);
        FloodgateService floodgateService = new FloodgateService(platformAdapter);
        ChatUI.setBedrockUuidResolver(uuid ->
                FloodgateService.isFloodgateUuidFormat(uuid)
                        || floodgateService.isFloodgateId(uuid)
                        || floodgateService.isBedrockPlayer(uuid));
        this.bedrockSyncService = floodgateService.isFloodgateInstalled()
                ? new BedrockSyncService(platformAdapter, bedrockSyncRepository, authRepository, floodgateService)
                : null;
        AltDetectionService altDetectionService = new AltDetectionService(platformAdapter, altRepository, bedrockSyncService);
        this.activityLogService = new ActivityLogService(platformAdapter, activityLogRepository);
        if (this.bedrockSyncService != null) {
            this.bedrockSyncService.setActivityLogService(this.activityLogService);
        }
        ResetCodeGuard resetCodeGuard = new ResetCodeGuard();

        BridgeCodec bridgeCodec = BridgeCodec.fromConfig(config);
        ProxyServer proxy = getProxy();
        ProxyBridgeMessenger messenger = new ProxyBridgeMessenger() {
            @Override
            public void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload) {
                ProxiedPlayer player = proxy.getPlayer(playerUuid);
                if (player != null) {
                    Server server = player.getServer();
                    if (server != null) {
                        server.sendData(BridgeConstants.CHANNEL, signedPayload);
                    }
                }
            }

            @Override
            public void connectPlayer(UUID playerUuid, String serverName) {
                ProxiedPlayer player = proxy.getPlayer(playerUuid);
                if (player == null) {
                    return;
                }
                ServerInfo target = proxy.getServerInfo(serverName);
                if (target != null && (player.getServer() == null
                        || !player.getServer().getInfo().getName().equalsIgnoreCase(serverName))) {
                    player.connect(target);
                }
            }

            @Override
            public void disconnectPlayer(UUID playerUuid, String miniMessageReason) {
                platformAdapter.getPlayer(playerUuid).ifPresent(p -> p.kickMiniMessage(miniMessageReason));
            }
        };

        this.sessionManager = new ProxySessionManager(
                platformAdapter,
                authRepository,
                mojangService,
                floodgateService,
                bedrockSyncService,
                altDetectionService,
                bridgeCodec,
                messenger,
                lockdownMode
        );
        AuthService authService = new AuthService(platformAdapter, authRepository, sessionManager);
        this.sessionManager.setActivityLogService(this.activityLogService);
        this.sessionManager.setResetCodeGuard(resetCodeGuard);
        this.sessionManager.setPasswordResetRepository(passwordResetRepository);
        authService.setActivityLogService(this.activityLogService);
        authService.setPasswordResetSupport(passwordResetRepository, resetCodeGuard);

        ProxyCommandProcessor commandProcessor = new ProxyCommandProcessor(
                platformAdapter,
                authRepository,
                altRepository,
                authService,
                floodgateService,
                bedrockSyncService,
                altDetectionService,
                sessionManager,
                () -> {
                    try {
                        if (ConfigTemplateInstaller.syncMissingDefaults(
                                dataDir,
                                ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                                getClass().getClassLoader()
                        )) {
                            config.reload();
                        }
                    } catch (Exception ignored) {
                    }
                    boolean invalidSecret = BridgeCodec.isBridgeSecretInvalid(config, logger);
                    sessionManager.updateBridgeCodec(BridgeCodec.fromConfig(config));
                    sessionManager.setLockdownMode(databaseManager.isLockdownMode() || invalidSecret);
                }
        );
        commandProcessor.setActivityLogService(this.activityLogService);
        commandProcessor.setPasswordResetRepository(passwordResetRepository);

        proxy.registerChannel(BridgeConstants.CHANNEL);
        proxy.getPluginManager().registerListener(this, new BungeePreLoginListener(this, platformAdapter, sessionManager, floodgateService));
        proxy.getPluginManager().registerListener(this, new BungeeServerGuard(platformAdapter, proxy, sessionManager));
        BungeeCommands.registerAll(this, platformAdapter, commandProcessor);

        StartupBannerFormatter.logStartupBanner(
                logger,
                getDescription().getVersion(),
                "BungeeCord Proxy",
                "BUNGEECORD PROXY",
                java.util.List.of(
                        "Storage: " + databaseManager.getDatabaseType().name(),
                        "Floodgate / SJB: " + (floodgateService.isFloodgateInstalled() ? "ENABLED" : "Java-only"),
                        "Auth-Lobby Sync: " + (sessionManager.isBridgeEnabled() ? "ENABLED" : "DISABLED")
                ),
                !lockdownMode
        );
        this.logFilter = BungeeSensitiveCommandFilter.install(proxy.getLogger());

        this.updateChecker = new UpdateCheckerService(
                getDescription().getVersion(),
                "BungeeCord Proxy",
                UpdateCheckerService.resolveCheckIntervalMillis(config)
        );
        this.sessionManager.setUpdateChecker(this.updateChecker);
        this.updateChecker.startWithAdapter(platformAdapter);
        this.updateChecker.markStartupCompleted(res -> StartupBannerFormatter.logUpdateCheckResult(logger, res));
    }

    @Override
    public void onDisable() {
        ChatUI.setBedrockUuidResolver(null);
        if (updateChecker != null) {
            updateChecker.shutdown();
            updateChecker = null;
        }
        if (logFilter != null) {
            logFilter.uninstall(getProxy().getLogger());
            logFilter = null;
        }
        if (sessionManager != null) {
            sessionManager.shutdown();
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
    }
}

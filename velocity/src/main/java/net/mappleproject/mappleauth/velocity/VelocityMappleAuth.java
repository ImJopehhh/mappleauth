package net.mappleproject.mappleauth.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Dependency;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import net.mappleproject.mappleauth.common.bridge.BridgeCodec;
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
import org.slf4j.Logger;

import java.nio.file.Path;
import java.util.UUID;

@Plugin(
        id = "mappleauth",
        name = "MappleAuth",
        version = "1.3.0",
        description = "Modern Hybrid Authentication System for Velocity, BungeeCord, and Paper",
        authors = {"MappleProject"},
        dependencies = {
                @Dependency(id = "floodgate", optional = true)
        }
)
public class VelocityMappleAuth {

    private final ProxyServer proxy;
    private final Logger slf4jLogger;
    private final Path dataDirectory;

    private PluginExecutors executors;
    private DatabaseManager databaseManager;
    private BedrockSyncService bedrockSyncService;
    private ActivityLogService activityLogService;
    private ProxySessionManager sessionManager;
    private VelocityPlatformAdapter platformAdapter;
    private VelocitySensitiveCommandFilter logFilter;
    private UpdateCheckerService updateChecker;

    @Inject
    public VelocityMappleAuth(ProxyServer proxy, Logger logger, @DataDirectory Path dataDirectory) {
        this.proxy = proxy;
        this.slf4jLogger = logger;
        this.dataDirectory = dataDirectory;
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        VelocityLoggerBridge julLogger = new VelocityLoggerBridge(slf4jLogger);

        boolean generatedSecret = false;
        try {
            generatedSecret = ConfigTemplateInstaller.installIfMissing(
                    dataDirectory,
                    ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                    getClass().getClassLoader()
            );
            if (ConfigTemplateInstaller.syncMissingDefaults(
                    dataDirectory,
                    ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                    getClass().getClassLoader()
            )) {
                julLogger.info("[Config] Added missing default configuration keys to proxy config.yml.");
            }
        } catch (Exception e) {
            julLogger.severe("[Config] Failed to install default proxy config.yml: " + e.getMessage());
        }

        PluginConfig config = new YamlPluginConfig(dataDirectory.resolve("config.yml"));
        if (generatedSecret) {
            String secret = config.getString("proxy.auth-lobby.shared-secret", config.getString("proxy.bridge.shared-secret", ""));
            julLogger.info("========================================================");
            julLogger.info("  Generated a new proxy.auth-lobby.shared-secret in config.yml");
            julLogger.info("  Copy this exact secret to your Auth/Lobby Paper config.yml:");
            julLogger.info("  " + secret);
            julLogger.info("========================================================");
        }

        int configuredBcrypt = config.getInt("settings.performance.bcrypt-threads", 0);
        this.executors = new PluginExecutors(true, configuredBcrypt);

        this.platformAdapter = new VelocityPlatformAdapter(
                this, proxy, dataDirectory, julLogger, config, executors
        );

        this.databaseManager = new DatabaseManager(platformAdapter);
        this.databaseManager.initialize();

        boolean bridgeSecretInvalid = BridgeCodec.isBridgeSecretInvalid(config, julLogger);
        boolean lockdownMode = databaseManager.isLockdownMode() || bridgeSecretInvalid;
        if (lockdownMode) {
            julLogger.severe("========================================================");
            julLogger.severe("  MAPPLEAUTH RUNNING IN FAIL-CLOSED LOCKDOWN MODE");
            julLogger.severe(databaseManager.isLockdownUnconfigured()
                    ? "  MySQL selected, but credentials are not configured in config.yml."
                    : (bridgeSecretInvalid
                        ? "  proxy.bridge.enabled is true, but proxy.bridge.shared-secret is missing or < 32 chars."
                        : "  Database initialization failed. Check database settings above."));
            julLogger.severe("  All incoming connections will be rejected until resolved.");
            julLogger.severe("========================================================");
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
        ProxyBridgeMessenger messenger = new ProxyBridgeMessenger() {
            @Override
            public void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload) {
                proxy.getPlayer(playerUuid)
                        .flatMap(com.velocitypowered.api.proxy.Player::getCurrentServer)
                        .ifPresent(conn -> conn.sendPluginMessage(VelocityServerGuard.BRIDGE_CHANNEL, signedPayload));
            }

            @Override
            public void connectPlayer(UUID playerUuid, String serverName) {
                proxy.getPlayer(playerUuid).ifPresent(player -> proxy.getServer(serverName).ifPresent(target -> {
                    boolean alreadyThere = player.getCurrentServer()
                            .map(c -> c.getServerInfo().getName().equalsIgnoreCase(serverName))
                            .orElse(false);
                    if (!alreadyThere) {
                        player.createConnectionRequest(target).fireAndForget();
                    }
                }));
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
                                dataDirectory,
                                ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                                getClass().getClassLoader()
                        )) {
                            config.reload();
                        }
                    } catch (Exception ignored) {
                    }
                    boolean invalidSecret = BridgeCodec.isBridgeSecretInvalid(config, julLogger);
                    sessionManager.updateBridgeCodec(BridgeCodec.fromConfig(config));
                    sessionManager.setLockdownMode(databaseManager.isLockdownMode() || invalidSecret);
                }
        );
        commandProcessor.setActivityLogService(this.activityLogService);
        commandProcessor.setPasswordResetRepository(passwordResetRepository);

        proxy.getChannelRegistrar().register(VelocityServerGuard.BRIDGE_CHANNEL);
        proxy.getEventManager().register(this, new VelocityPreLoginListener(platformAdapter, sessionManager, floodgateService));
        proxy.getEventManager().register(this, new VelocityServerGuard(platformAdapter, proxy, sessionManager));
        VelocityCommands.registerAll(this, platformAdapter, commandProcessor);

        StartupBannerFormatter.logStartupBanner(
                julLogger,
                "1.3.0",
                "Velocity Proxy",
                "VELOCITY PROXY",
                java.util.List.of(
                        "Storage: " + databaseManager.getDatabaseType().name(),
                        "Floodgate / SJB: " + (floodgateService.isFloodgateInstalled() ? "ENABLED" : "Java-only"),
                        "Auth-Lobby Sync: " + (sessionManager.isBridgeEnabled() ? "ENABLED" : "DISABLED")
                ),
                !lockdownMode
        );
        this.logFilter = VelocitySensitiveCommandFilter.install();

        String pluginVersion = VelocityMappleAuth.class.getAnnotation(Plugin.class).version();
        this.updateChecker = new UpdateCheckerService(
                pluginVersion,
                "Velocity Proxy",
                UpdateCheckerService.resolveCheckIntervalMillis(config)
        );
        this.sessionManager.setUpdateChecker(this.updateChecker);
        this.updateChecker.startWithAdapter(platformAdapter);
        this.updateChecker.markStartupCompleted(res -> StartupBannerFormatter.logUpdateCheckResult(julLogger, res));
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        ChatUI.setBedrockUuidResolver(null);
        if (updateChecker != null) {
            updateChecker.shutdown();
            updateChecker = null;
        }
        if (logFilter != null) {
            logFilter.deactivate();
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

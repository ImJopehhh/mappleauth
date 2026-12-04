package net.mappleproject.mappleauth;

import com.comphenix.protocol.ProtocolLibrary;
import io.papermc.paper.command.brigadier.Commands;
import io.papermc.paper.plugin.lifecycle.event.types.LifecycleEvents;
import net.mappleproject.mappleauth.bootstrap.MappleAuthBootstrap;
import net.mappleproject.mappleauth.command.AdminAuthCommand;
import net.mappleproject.mappleauth.command.MemberAuthCommand;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.compat.ServerCompatibilityChecker;
import net.mappleproject.mappleauth.paper.PaperAuthSessionGateway;
import net.mappleproject.mappleauth.paper.PaperPlatformAdapter;
import net.mappleproject.mappleauth.paper.PaperPlatformPlayer;
import org.bukkit.entity.Player;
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
import net.mappleproject.mappleauth.protocol.ProtocolLibAuthListener;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.List;
import java.util.logging.Level;

public final class MappleAuth extends JavaPlugin {

    static {
        // Paksa JVM untuk memprioritaskan rute IPv4 agar request ke api.mojang.com tidak hang
        System.setProperty("java.net.preferIPv4Addresses", "true");
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private static MappleAuth instance;

    private PlatformAdapter platformAdapter;
    private DatabaseManager databaseManager;
    private AuthRepository authRepository;
    private MojangCacheRepository mojangCacheRepository;
    private BedrockSyncRepository bedrockSyncRepository;
    private AltRepository altRepository;
    private MojangService mojangService;
    private FloodgateService floodgateService;
    private BedrockSyncService bedrockSyncService;
    private AltDetectionService altDetectionService;
    private AuthLimboManager limboManager;
    private AuthService authService;
    private AuthDialogRenderer dialogRenderer;
    private ProtocolLibAuthListener protocolListener;
    private PluginExecutors executors;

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
            getLogger().severe("MappleAuth requires Paper, Purpur, or Folia 1.21.6+ (Paper Dialog & Region Scheduler APIs). Disabling...");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        saveDefaultConfig();
        int configuredBcrypt = getConfig().getInt("settings.performance.bcrypt-threads", 0);
        this.executors = new PluginExecutors(false, configuredBcrypt);
        this.platformAdapter = new PaperPlatformAdapter(this);

        String platform = ServerCompatibilityChecker.detectPlatform();
        getLogger().info("Initializing MappleAuth on " + platform + " (" + getServer().getMinecraftVersion() + ")...");

        // 1. Inisialisasi Database Manager (MySQL / SQLite)
        this.databaseManager = new DatabaseManager(platformAdapter);
        this.databaseManager.initialize();

        if (this.databaseManager.isLockdownMode()) {
            this.protocolListener = new ProtocolLibAuthListener(this);
            com.comphenix.protocol.ProtocolLibrary.getProtocolManager()
                    .getAsynchronousManager()
                    .registerAsyncHandler(this.protocolListener)
                    .start();
            getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);

            registerLifecycleCommands();

            schedulePostStartupLockdownBanner();
            return;
        }

        // 2. Inisialisasi Repositories
        this.authRepository = new AuthRepository(platformAdapter, databaseManager);
        this.mojangCacheRepository = new MojangCacheRepository(platformAdapter, databaseManager);
        this.bedrockSyncRepository = new BedrockSyncRepository(platformAdapter, databaseManager);
        this.altRepository = new AltRepository(platformAdapter, databaseManager);

        // 3. Inisialisasi Services & Managers
        this.mojangService = new MojangService(platformAdapter, mojangCacheRepository);
        this.floodgateService = new FloodgateService(platformAdapter);
        if (this.floodgateService.isSjbAvailable()) {
            this.bedrockSyncService = new BedrockSyncService(platformAdapter, bedrockSyncRepository, authRepository, floodgateService);
        } else {
            this.bedrockSyncService = null;
            getLogger().info("[SJB] Synchronization Java-Bedrock disabled because Floodgate is not installed.");
        }
        this.altDetectionService = new AltDetectionService(platformAdapter, altRepository, bedrockSyncService);
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.limboManager = new AuthLimboManager(this);
        this.authService = new AuthService(platformAdapter, authRepository, new PaperAuthSessionGateway(this, limboManager));

        // 4. Registrasi ProtocolLib Hybrid Handshake Engine
        this.protocolListener = new ProtocolLibAuthListener(this);
        ProtocolLibrary.getProtocolManager()
                .getAsynchronousManager()
                .registerAsyncHandler(this.protocolListener)
                .start();

        // 5. Registrasi Event Listeners
        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);

        // 6. Registrasi Perintah Paper Lifecycle (BasicCommand)
        registerLifecycleCommands();

        if (floodgateService.isSjbAvailable()) {
            getLogger().info("MappleAuth successfully enabled! Ready for Official, Cracked, and Bedrock players.");
        } else {
            getLogger().info("MappleAuth successfully enabled! Ready for Official and Cracked players (Java-only mode).");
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

        if (protocolListener != null) {
            protocolListener.shutdown();
        }

        if (bedrockSyncService != null) {
            bedrockSyncService.unregisterFloodgateHook();
        }

        if (databaseManager != null) {
            databaseManager.close();
        }

        if (executors != null) {
            executors.shutdown();
        }

        instance = null;
        getLogger().info("MappleAuth disabled cleanly.");
    }

    public boolean isDatabaseLockdown() {
        return databaseManager != null && databaseManager.isLockdownMode();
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

    public AuthLimboManager getLimboManager() {
        return limboManager;
    }

    public AuthService getAuthService() {
        return authService;
    }

    public AuthDialogRenderer getDialogRenderer() {
        return dialogRenderer;
    }

    public ProtocolLibAuthListener getProtocolListener() {
        return protocolListener;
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

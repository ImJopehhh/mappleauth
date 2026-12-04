package net.mappleproject.mappleauth;

import com.comphenix.protocol.ProtocolLibrary;
import net.mappleproject.mappleauth.command.AdminAuthCommand;
import net.mappleproject.mappleauth.command.MemberAuthCommand;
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
import org.bukkit.command.PluginCommand;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.logging.Level;

public final class MappleAuth extends JavaPlugin {

    static {
        // Paksa JVM untuk memprioritaskan rute IPv4 agar request ke api.mojang.com tidak hang
        System.setProperty("java.net.preferIPv4Addresses", "true");
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private static MappleAuth instance;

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

    public static MappleAuth getInstance() {
        return instance;
    }

    @Override
    public void onLoad() {
        instance = this;
    }

    @Override
    public void onEnable() {
        saveDefaultConfig();

        getLogger().info("Initializing MappleAuth (Hybrid Authentication & Floodgate) for Paper 1.21.11...");

        // 1. Inisialisasi Database Manager (MySQL / SQLite)
        try {
            this.databaseManager = new DatabaseManager(this);
            this.databaseManager.initialize();
        } catch (Exception e) {
            getLogger().log(Level.SEVERE, "Failed to initialize DatabaseManager! Disabling MappleAuth...", e);
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        // 2. Inisialisasi Repositories
        this.authRepository = new AuthRepository(this, databaseManager);
        this.mojangCacheRepository = new MojangCacheRepository(this, databaseManager);
        this.bedrockSyncRepository = new BedrockSyncRepository(this, databaseManager);
        this.altRepository = new AltRepository(this, databaseManager);

        // 3. Inisialisasi Services & Managers
        this.mojangService = new MojangService(this, mojangCacheRepository);
        this.floodgateService = new FloodgateService(this);
        if (this.floodgateService.isSjbAvailable()) {
            this.bedrockSyncService = new BedrockSyncService(this, bedrockSyncRepository, floodgateService);
        } else {
            this.bedrockSyncService = null;
            getLogger().info("[SJB] Synchronization Java-Bedrock disabled because Floodgate is not installed.");
        }
        this.altDetectionService = new AltDetectionService(this, altRepository);
        this.dialogRenderer = new AuthDialogRenderer(this);
        this.limboManager = new AuthLimboManager(this);
        this.authService = new AuthService(this, limboManager);

        // 4. Registrasi ProtocolLib Hybrid Handshake Engine
        this.protocolListener = new ProtocolLibAuthListener(this);
        ProtocolLibrary.getProtocolManager()
                .getAsynchronousManager()
                .registerAsyncHandler(this.protocolListener)
                .start();

        // 5. Registrasi Event Listeners
        getServer().getPluginManager().registerEvents(new PlayerJoinListener(this), this);
        getServer().getPluginManager().registerEvents(new AuthLimboListener(this, limboManager), this);

        // 6. Registrasi Perintah Member (/mappleauth, /login, /register, /logout, /changepw, /sync)
        MemberAuthCommand memberHandler = new MemberAuthCommand(this);
        registerCommand("mappleauth", memberHandler);
        registerCommand("login", memberHandler);
        registerCommand("register", memberHandler);
        registerCommand("logout", memberHandler);
        registerCommand("changepassword", memberHandler);
        registerCommand("sync", memberHandler);

        // 7. Registrasi Perintah Admin (/mappleauthadmin)
        AdminAuthCommand adminHandler = new AdminAuthCommand(this);
        registerCommand("mappleauthadmin", adminHandler);

        if (floodgateService.isSjbAvailable()) {
            getLogger().info("MappleAuth successfully enabled! Ready for Official, Cracked, and Bedrock players.");
        } else {
            getLogger().info("MappleAuth successfully enabled! Ready for Official and Cracked players (Java-only mode).");
        }
    }

    private void registerCommand(String name, org.bukkit.command.CommandExecutor executor) {
        PluginCommand cmd = getCommand(name);
        if (cmd != null) {
            cmd.setExecutor(executor);
            if (executor instanceof org.bukkit.command.TabCompleter completer) {
                cmd.setTabCompleter(completer);
            }
        }
    }

    @Override
    public void onDisable() {
        getLogger().info("Disabling MappleAuth...");

        if (bedrockSyncService != null) {
            bedrockSyncService.unregisterFloodgateHook();
        }

        if (databaseManager != null) {
            databaseManager.close();
        }

        instance = null;
        getLogger().info("MappleAuth disabled cleanly.");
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

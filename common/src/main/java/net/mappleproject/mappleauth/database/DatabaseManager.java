package net.mappleproject.mappleauth.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PluginConfig;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.logging.Level;

public class DatabaseManager {

    private final PlatformAdapter plugin;
    private DatabaseType databaseType = DatabaseType.SQLITE;
    private HikariDataSource dataSource;
    private volatile boolean lockdownMode = false;
    private volatile boolean lockdownUnconfigured = false;

    public DatabaseManager(PlatformAdapter plugin) {
        this.plugin = plugin;
    }

    public void initialize() {
        PluginConfig config = plugin.getConfig();
        String typeString = config.getString("database.type", "SQLITE");
        this.databaseType = DatabaseType.fromString(typeString);
        this.lockdownMode = false;
        this.lockdownUnconfigured = false;

        plugin.getLogger().info("Initializing database with storage type: " + databaseType);

        HikariConfig hikariConfig = new HikariConfig();

        switch (databaseType) {
            case MYSQL -> {
                String host = config.getString("database.mysql.host", "");
                int port = config.getInt("database.mysql.port", 3306);
                String database = config.getString("database.mysql.database", "");
                String username = config.getString("database.mysql.username", "");
                String password = config.getString("database.mysql.password", "");
                boolean useSsl = config.getBoolean("database.mysql.use-ssl", false);

                DatabaseConfigValidator.ValidationResult validation =
                        DatabaseConfigValidator.validateMySql(host, port, database, username, password);
                if (!validation.valid()) {
                    this.lockdownMode = true;
                    this.lockdownUnconfigured = validation.unconfigured();
                    plugin.getLogger().severe("[Database] FAIL: " + validation.reason() + " Entering fail-closed lockdown mode.");
                    return;
                }

                int maxPool = config.getInt("database.mysql.pool.maximum-pool-size", 10);
                int minIdle = config.getInt("database.mysql.pool.minimum-idle", 2);
                long connTimeout = config.getLong("database.mysql.pool.connection-timeout-ms", 10000L);
                long idleTimeout = config.getLong("database.mysql.pool.idle-timeout-ms", 600000L);
                long maxLifetime = config.getLong("database.mysql.pool.max-lifetime-ms", 1800000L);

                hikariConfig.setDriverClassName("com.mysql.cj.jdbc.Driver");
                String jdbcUrl = String.format(
                    "jdbc:mysql://%s:%d/%s?useSSL=%s&allowPublicKeyRetrieval=true&serverTimezone=UTC&characterEncoding=utf8&autoReconnect=true",
                    host, port, database, useSsl
                );
                hikariConfig.setJdbcUrl(jdbcUrl);
                hikariConfig.setUsername(username);
                hikariConfig.setPassword(password);
                hikariConfig.setMaximumPoolSize(maxPool);
                hikariConfig.setMinimumIdle(minIdle);
                hikariConfig.setConnectionTimeout(connTimeout);
                hikariConfig.setIdleTimeout(idleTimeout);
                hikariConfig.setMaxLifetime(maxLifetime);
                hikariConfig.setPoolName("MappleAuth-MySQLPool");

                hikariConfig.addDataSourceProperty("cachePrepStmts", "true");
                hikariConfig.addDataSourceProperty("prepStmtCacheSize", "250");
                hikariConfig.addDataSourceProperty("prepStmtCacheSqlLimit", "2048");
                hikariConfig.addDataSourceProperty("useServerPrepStmts", "true");
            }
            case SQLITE -> {
                String fileName = config.getString("database.sqlite.file", "database.db");
                File dbFile = resolveSqliteFile(plugin.getDataDirectory().toFile(), fileName);
                plugin.getLogger().info("SQLite database file: " + dbFile.getAbsolutePath());

                try {
                    DatabaseDriverResolver.DriverResolution resolution =
                            DatabaseDriverResolver.ensureSqliteDriver(plugin.getDataDirectory(), plugin.getLogger());
                    if (resolution == DatabaseDriverResolver.DriverResolution.ON_CLASSPATH) {
                        hikariConfig.setDriverClassName(DatabaseDriverResolver.SQLITE_DRIVER_CLASS);
                    }
                } catch (Exception e) {
                    this.lockdownMode = true;
                    this.lockdownUnconfigured = false;
                    plugin.getLogger().log(Level.SEVERE, "[Database] FAIL: Could not prepare SQLite JDBC driver. Entering fail-closed lockdown mode.", e);
                    return;
                }

                hikariConfig.setJdbcUrl("jdbc:sqlite:" + dbFile.getAbsolutePath());
                hikariConfig.setMaximumPoolSize(1); // SQLite is single-writer file-based
                hikariConfig.setConnectionTestQuery("SELECT 1");
                hikariConfig.setPoolName("MappleAuth-SQLitePool");
            }
        }

        try {
            this.dataSource = new HikariDataSource(hikariConfig);
            createTables();
        } catch (Exception e) {
            this.lockdownMode = true;
            this.lockdownUnconfigured = false;
            if (this.dataSource != null && !this.dataSource.isClosed()) {
                this.dataSource.close();
            }
            plugin.getLogger().log(Level.SEVERE, "[Database] FAIL: Could not initialize " + databaseType + " database connection. Entering fail-closed lockdown mode.", e);
        }
    }

    public boolean isLockdownMode() {
        return lockdownMode;
    }

    public boolean isLockdownUnconfigured() {
        return lockdownUnconfigured;
    }

    public static File resolveSqliteFile(File dataFolder, String fileName) {
        if (!dataFolder.exists()) {
            dataFolder.mkdirs();
        }
        File dataDir = new File(dataFolder, "data");
        if (!dataDir.exists()) {
            dataDir.mkdirs();
        }
        String sanitized = (fileName == null || fileName.isBlank()) ? "database.db" : new File(fileName.trim()).getName();
        if (sanitized.isEmpty() || ".".equals(sanitized) || "..".equals(sanitized)) {
            sanitized = "database.db";
        }
        File targetDb = new File(dataDir, sanitized);
        File legacyDb = new File(dataFolder, sanitized);
        if (legacyDb.isFile() && !targetDb.exists()) {
            try {
                Files.move(legacyDb.toPath(), targetDb.toPath(), StandardCopyOption.REPLACE_EXISTING);
                for (String sidecarSuffix : new String[]{"-wal", "-shm"}) {
                    File legacySidecar = new File(dataFolder, sanitized + sidecarSuffix);
                    File targetSidecar = new File(dataDir, sanitized + sidecarSuffix);
                    if (legacySidecar.isFile() && !targetSidecar.exists()) {
                        Files.move(legacySidecar.toPath(), targetSidecar.toPath(), StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            } catch (IOException e) {
                return legacyDb;
            }
        }
        return targetDb;
    }

    private void createTables() {
        if (databaseType == DatabaseType.MYSQL) {
            createMySQLTables();
        } else {
            createSQLiteTables();
        }
    }

    private void createMySQLTables() {
        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            // Auto-migration from legacy table names if present
            executeIgnore(stmt, "RENAME TABLE auth_users TO mappleauth_users;");
            executeIgnore(stmt, "RENAME TABLE mojang_cache TO mappleauth_cache;");

            String createAuthUsersTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_users (
                    uuid VARCHAR(36) NOT NULL PRIMARY KEY,
                    username VARCHAR(16) NOT NULL,
                    account_type VARCHAR(10) NOT NULL,
                    password_hash VARCHAR(255) DEFAULT NULL,
                    is_official_locked TINYINT DEFAULT 0,
                    bedrock_xuid VARCHAR(32) DEFAULT NULL,
                    session_expiry TIMESTAMP NULL DEFAULT NULL,
                    first_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    last_ip VARCHAR(45),
                    tos_accepted INT DEFAULT 0
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createMojangCacheTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_cache (
                    username VARCHAR(16) NOT NULL PRIMARY KEY,
                    is_premium INT NOT NULL,
                    mojang_uuid VARCHAR(36),
                    cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createLinksTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_links (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    bedrock_xuid VARCHAR(32) NOT NULL UNIQUE,
                    bedrock_name VARCHAR(64) NOT NULL,
                    java_uuid VARCHAR(36) NOT NULL UNIQUE,
                    java_name VARCHAR(16) NOT NULL,
                    linked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createTokensTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_tokens (
                    token VARCHAR(6) NOT NULL PRIMARY KEY,
                    bedrock_xuid VARCHAR(32) NOT NULL,
                    bedrock_name VARCHAR(64) NOT NULL,
                    target_java_name VARCHAR(16) NOT NULL,
                    target_java_uuid VARCHAR(36) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createIpHistoryTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_ip_history (
                    uuid VARCHAR(36) NOT NULL,
                    ip VARCHAR(45) NOT NULL,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    PRIMARY KEY (uuid, ip)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createAltExemptionsTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_alt_exemptions (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    target_type VARCHAR(10) NOT NULL,
                    target_value VARCHAR(64) NOT NULL UNIQUE,
                    reason VARCHAR(255) DEFAULT 'Whitelisted by admin',
                    exempted_by VARCHAR(36) DEFAULT 'CONSOLE',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createActivityLogsTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_activity_logs (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    event_datetime DATETIME NOT NULL,
                    event_type VARCHAR(32) NOT NULL,
                    player_uuid VARCHAR(36) DEFAULT NULL,
                    player_name VARCHAR(32) NOT NULL,
                    actor_uuid VARCHAR(36) DEFAULT NULL,
                    actor_name VARCHAR(32) DEFAULT NULL,
                    ip_address VARCHAR(45) DEFAULT NULL,
                    detail VARCHAR(200) DEFAULT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            String createResetCodesTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_reset_codes (
                    target_uuid VARCHAR(36) NOT NULL PRIMARY KEY,
                    target_username VARCHAR(16) NOT NULL,
                    code_hash VARCHAR(64) NOT NULL,
                    created_by_uuid VARCHAR(36) DEFAULT NULL,
                    created_by_name VARCHAR(32) NOT NULL,
                    created_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """;

            stmt.execute(createAuthUsersTable);
            stmt.execute(createMojangCacheTable);
            stmt.execute(createLinksTable);
            stmt.execute(createTokensTable);
            stmt.execute(createIpHistoryTable);
            stmt.execute(createAltExemptionsTable);
            stmt.execute(createActivityLogsTable);
            stmt.execute(createResetCodesTable);

            // Cleanup old legacy SJB tables
            executeIgnore(stmt, "DROP TABLE IF EXISTS auth_sync_tokens;");
            executeIgnore(stmt, "DROP TABLE IF EXISTS auth_bedrock_links;");

            // Indexes
            executeIgnore(stmt, "CREATE INDEX idx_mauth_username ON mappleauth_users(username);");
            executeIgnore(stmt, "CREATE INDEX idx_mauth_xuid ON mappleauth_users(bedrock_xuid);");
            executeIgnore(stmt, "CREATE INDEX idx_links_xuid ON mappleauth_links(bedrock_xuid);");
            executeIgnore(stmt, "CREATE INDEX idx_links_java_uuid ON mappleauth_links(java_uuid);");
            executeIgnore(stmt, "CREATE INDEX idx_links_java_name ON mappleauth_links(java_name);");
            executeIgnore(stmt, "CREATE INDEX idx_tokens_target ON mappleauth_tokens(target_java_name);");
            executeIgnore(stmt, "CREATE INDEX idx_ip_hist_ip ON mappleauth_ip_history(ip, last_seen);");
            executeIgnore(stmt, "CREATE INDEX idx_ip_hist_uuid ON mappleauth_ip_history(uuid);");
            executeIgnore(stmt, "CREATE INDEX idx_alt_exempt_val ON mappleauth_alt_exemptions(target_value);");
            executeIgnore(stmt, "CREATE INDEX idx_actlog_datetime ON mappleauth_activity_logs(event_datetime);");
            executeIgnore(stmt, "CREATE INDEX idx_actlog_name_dt ON mappleauth_activity_logs(player_name, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX idx_actlog_uuid_dt ON mappleauth_activity_logs(player_uuid, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX idx_actlog_type_dt ON mappleauth_activity_logs(event_type, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX idx_reset_codes_exp ON mappleauth_reset_codes(expires_at);");

            // Column migrations for existing tables
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN password_hash VARCHAR(255) DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN is_official_locked TINYINT DEFAULT 0;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN bedrock_xuid VARCHAR(32) DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN session_expiry TIMESTAMP NULL DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN tos_accepted INT DEFAULT 0;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_tokens ADD COLUMN target_java_uuid VARCHAR(36) DEFAULT NULL;");

            // Migration: lock all official accounts
            executeIgnore(stmt, "UPDATE mappleauth_users SET is_official_locked = 1 WHERE account_type = 'OFFICIAL' AND (is_official_locked IS NULL OR is_official_locked = 0);");

            plugin.getLogger().info("MySQL database tables & migrations initialized successfully.");
        } catch (SQLException e) {
            this.lockdownMode = true;
            plugin.getLogger().log(Level.SEVERE, "[Database] FAIL: Failed to create MySQL database tables! Entering fail-closed lockdown mode.", e);
        }
    }

    private void createSQLiteTables() {
        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            // Enable WAL mode, normal synchronous, busy timeout, and WAL checkpoint/temp tuning for busy SQLite
            executeIgnore(stmt, "PRAGMA journal_mode = WAL;");
            executeIgnore(stmt, "PRAGMA synchronous = NORMAL;");
            executeIgnore(stmt, "PRAGMA busy_timeout = 5000;");
            executeIgnore(stmt, "PRAGMA wal_autocheckpoint = 1000;");
            executeIgnore(stmt, "PRAGMA temp_store = MEMORY;");

            // Auto-migration from legacy table names if present
            executeIgnore(stmt, "ALTER TABLE auth_users RENAME TO mappleauth_users;");
            executeIgnore(stmt, "ALTER TABLE mojang_cache RENAME TO mappleauth_cache;");

            String createAuthUsersTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_users (
                    uuid VARCHAR(36) PRIMARY KEY,
                    username VARCHAR(16) NOT NULL,
                    account_type VARCHAR(10) NOT NULL,
                    password_hash VARCHAR(255) DEFAULT NULL,
                    is_official_locked INTEGER DEFAULT 0,
                    bedrock_xuid VARCHAR(32) DEFAULT NULL,
                    session_expiry TIMESTAMP NULL DEFAULT NULL,
                    first_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_ip VARCHAR(45),
                    tos_accepted INTEGER DEFAULT 0
                );
                """;

            String createMojangCacheTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_cache (
                    username VARCHAR(16) PRIMARY KEY,
                    is_premium INTEGER NOT NULL,
                    mojang_uuid VARCHAR(36),
                    cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """;

            String createLinksTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bedrock_xuid VARCHAR(32) NOT NULL UNIQUE,
                    bedrock_name VARCHAR(64) NOT NULL,
                    java_uuid VARCHAR(36) NOT NULL UNIQUE,
                    java_name VARCHAR(16) NOT NULL,
                    linked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """;

            String createTokensTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_tokens (
                    token VARCHAR(6) PRIMARY KEY,
                    bedrock_xuid VARCHAR(32) NOT NULL,
                    bedrock_name VARCHAR(64) NOT NULL,
                    target_java_name VARCHAR(16) NOT NULL,
                    target_java_uuid VARCHAR(36) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL
                );
                """;

            String createIpHistoryTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_ip_history (
                    uuid VARCHAR(36) NOT NULL,
                    ip VARCHAR(45) NOT NULL,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (uuid, ip)
                );
                """;

            String createAltExemptionsTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_alt_exemptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_type VARCHAR(10) NOT NULL,
                    target_value VARCHAR(64) NOT NULL UNIQUE,
                    reason VARCHAR(255) DEFAULT 'Whitelisted by admin',
                    exempted_by VARCHAR(36) DEFAULT 'CONSOLE',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """;

            String createActivityLogsTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_datetime DATETIME NOT NULL,
                    event_type VARCHAR(32) NOT NULL,
                    player_uuid VARCHAR(36) DEFAULT NULL,
                    player_name VARCHAR(32) NOT NULL,
                    actor_uuid VARCHAR(36) DEFAULT NULL,
                    actor_name VARCHAR(32) DEFAULT NULL,
                    ip_address VARCHAR(45) DEFAULT NULL,
                    detail VARCHAR(200) DEFAULT NULL
                );
                """;

            String createResetCodesTable = """
                CREATE TABLE IF NOT EXISTS mappleauth_reset_codes (
                    target_uuid VARCHAR(36) NOT NULL PRIMARY KEY,
                    target_username VARCHAR(16) NOT NULL,
                    code_hash VARCHAR(64) NOT NULL,
                    created_by_uuid VARCHAR(36) DEFAULT NULL,
                    created_by_name VARCHAR(32) NOT NULL,
                    created_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL
                );
                """;

            stmt.execute(createAuthUsersTable);
            stmt.execute(createMojangCacheTable);
            stmt.execute(createLinksTable);
            stmt.execute(createTokensTable);
            stmt.execute(createIpHistoryTable);
            stmt.execute(createAltExemptionsTable);
            stmt.execute(createActivityLogsTable);
            stmt.execute(createResetCodesTable);

            // Cleanup old legacy SJB tables
            executeIgnore(stmt, "DROP TABLE IF EXISTS auth_sync_tokens;");
            executeIgnore(stmt, "DROP TABLE IF EXISTS auth_bedrock_links;");

            // Column migrations for existing SQLite setups
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN password_hash VARCHAR(255) DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN is_official_locked INTEGER DEFAULT 0;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN bedrock_xuid VARCHAR(32) DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN session_expiry TIMESTAMP NULL DEFAULT NULL;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_users ADD COLUMN tos_accepted INTEGER DEFAULT 0;");
            executeIgnore(stmt, "ALTER TABLE mappleauth_tokens ADD COLUMN target_java_uuid VARCHAR(36) DEFAULT NULL;");

            // Migration: lock all official accounts
            executeIgnore(stmt, "UPDATE mappleauth_users SET is_official_locked = 1 WHERE account_type = 'OFFICIAL' AND (is_official_locked IS NULL OR is_official_locked = 0);");

            // Indexes
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_mauth_username ON mappleauth_users(username);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_mauth_xuid ON mappleauth_users(bedrock_xuid);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_links_xuid ON mappleauth_links(bedrock_xuid);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_links_java_uuid ON mappleauth_links(java_uuid);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_links_java_name ON mappleauth_links(java_name);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_tokens_target ON mappleauth_tokens(target_java_name);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_ip_hist_ip ON mappleauth_ip_history(ip, last_seen);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_ip_hist_uuid ON mappleauth_ip_history(uuid);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_alt_exempt_val ON mappleauth_alt_exemptions(target_value);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_actlog_datetime ON mappleauth_activity_logs(event_datetime);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_actlog_name_dt ON mappleauth_activity_logs(player_name, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_actlog_uuid_dt ON mappleauth_activity_logs(player_uuid, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_actlog_type_dt ON mappleauth_activity_logs(event_type, event_datetime);");
            executeIgnore(stmt, "CREATE INDEX IF NOT EXISTS idx_reset_codes_exp ON mappleauth_reset_codes(expires_at);");

            plugin.getLogger().info("SQLite database tables & migrations initialized successfully.");
        } catch (SQLException e) {
            this.lockdownMode = true;
            plugin.getLogger().log(Level.SEVERE, "[Database] FAIL: Failed to create SQLite database tables! Entering fail-closed lockdown mode.", e);
        }
    }

    private void executeIgnore(Statement stmt, String sql) {
        try {
            stmt.execute(sql);
        } catch (SQLException ignored) {
            // Kolom atau indeks sudah ada
        }
    }

    public Connection getConnection() throws SQLException {
        if (dataSource == null || dataSource.isClosed()) {
            throw new SQLException("DataSource is closed or not initialized!");
        }
        return dataSource.getConnection();
    }

    public DatabaseType getDatabaseType() {
        return databaseType;
    }

    public boolean isMySQL() {
        return databaseType == DatabaseType.MYSQL;
    }

    public void close() {
        if (dataSource != null && !dataSource.isClosed()) {
            dataSource.close();
            plugin.getLogger().info("Database connection closed.");
        }
    }
}

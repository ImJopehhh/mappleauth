package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class AuthRepositoryCountTest {

    @TempDir
    Path tempDir;

    @Test
    void countsStoredAccountsGroupedByAccountTypeOnSqlite() {
        PluginExecutors executors = new PluginExecutors(false, 1);
        DatabaseManager db = new DatabaseManager(new StubPlatform(tempDir, executors));
        try {
            db.initialize();
            assertFalse(db.isLockdownMode(), "SQLite test DB should initialize cleanly");

            AuthRepository repo = new AuthRepository(new StubPlatform(tempDir, executors), db);
            Timestamp now = new Timestamp(System.currentTimeMillis());

            repo.saveOrUpdate(new AuthPlayer(UUID.randomUUID(), "CrackOne", AccountType.CRACK, "hash1", false, null, null, now, now, "127.0.0.1")).join();
            repo.saveOrUpdate(new AuthPlayer(UUID.randomUUID(), "CrackTwo", AccountType.CRACK, "hash2", false, null, null, now, now, "127.0.0.1")).join();
            repo.saveOrUpdate(new AuthPlayer(UUID.randomUUID(), "OfficialOne", AccountType.OFFICIAL, null, true, null, null, now, now, "127.0.0.2")).join();
            repo.saveOrUpdate(new AuthPlayer(UUID.randomUUID(), ".BedrockOne", AccountType.BEDROCK, null, false, "2535000000000001", null, now, now, "127.0.0.3")).join();

            Map<AccountType, Integer> counts = repo.countAccountTypesBlocking();
            assertEquals(2, counts.getOrDefault(AccountType.CRACK, 0));
            assertEquals(1, counts.getOrDefault(AccountType.OFFICIAL, 0));
            assertEquals(1, counts.getOrDefault(AccountType.BEDROCK, 0));
        } finally {
            db.close();
            executors.shutdown();
        }
    }

    @Test
    void returnsEmptyMapWhenDatabaseIsInLockdown() {
        PluginExecutors executors = new PluginExecutors(false, 1);
        PluginConfig mysqlUnconfigured = new StubConfig("MYSQL");
        DatabaseManager db = new DatabaseManager(new StubPlatform(tempDir, executors, mysqlUnconfigured));
        try {
            db.initialize();
            assertTrue(db.isLockdownMode());
            AuthRepository repo = new AuthRepository(new StubPlatform(tempDir, executors, mysqlUnconfigured), db);
            assertTrue(repo.countAccountTypesBlocking().isEmpty());
        } finally {
            db.close();
            executors.shutdown();
        }
    }

    private static final class StubConfig implements PluginConfig {
        private final String dbType;

        StubConfig(String dbType) {
            this.dbType = dbType;
        }

        @Override public void reload() {}
        @Override public String getString(String path, String def) {
            if ("database.type".equals(path)) return dbType;
            if ("database.sqlite.file".equals(path)) return "count_test.db";
            return def;
        }
        @Override public int getInt(String path, int def) { return def; }
        @Override public long getLong(String path, long def) { return def; }
        @Override public boolean getBoolean(String path, boolean def) { return def; }
        @Override public List<String> getStringList(String path) { return List.of(); }
    }

    private static final class StubPlatform implements PlatformAdapter {
        private final Path dir;
        private final PluginExecutors executors;
        private final PluginConfig config;

        StubPlatform(Path dir, PluginExecutors executors) {
            this(dir, executors, new StubConfig("SQLITE"));
        }

        StubPlatform(Path dir, PluginExecutors executors, PluginConfig config) {
            this.dir = dir;
            this.executors = executors;
            this.config = config;
        }

        @Override public Logger getLogger() { return Logger.getLogger("AuthRepositoryCountTest"); }
        @Override public Path getDataDirectory() { return dir; }
        @Override public PluginConfig getConfig() { return config; }
        @Override public PluginExecutors getExecutors() { return executors; }
        @Override public boolean isProxy() { return false; }
        @Override public boolean isPluginEnabled(String pluginName) { return false; }
        @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
        @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
        @Override public Collection<? extends PlatformPlayer> getOnlinePlayers() { return List.of(); }
        @Override public void runAsync(Runnable task) { task.run(); }
        @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) { return () -> {}; }
        @Override public void broadcastWithPermission(String permission, String miniMessage) {}
    }
}

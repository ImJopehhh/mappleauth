package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.sql.*;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

public class MojangCacheRepository {

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public record CachedMojangProfile(boolean isOfficial, UUID mojangUuid, Timestamp cachedAt) {
        @Deprecated
        public boolean isPremium() {
            return isOfficial();
        }
    }

    public MojangCacheRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public CompletableFuture<Optional<CachedMojangProfile>> getCached(String username, long maxAgeMillis) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT is_premium, mojang_uuid, cached_at FROM mappleauth_cache WHERE LOWER(username) = LOWER(?);";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, username);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        Timestamp cachedAt = rs.getTimestamp("cached_at");
                        if (cachedAt != null && System.currentTimeMillis() - cachedAt.getTime() <= maxAgeMillis) {
                            boolean isOfficial = rs.getInt("is_premium") == 1;
                            String rawUuid = rs.getString("mojang_uuid");
                            UUID mojangUuid = (rawUuid != null && !rawUuid.isEmpty()) ? UUID.fromString(rawUuid) : null;
                            return Optional.of(new CachedMojangProfile(isOfficial, mojangUuid, cachedAt));
                        }
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error reading mappleauth_cache for: " + username, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Void> cacheResult(String username, boolean isOfficial, UUID mojangUuid) {
        return CompletableFuture.runAsync(() -> {
            String upsertQuery = databaseManager.isMySQL()
                ? """
                    INSERT INTO mappleauth_cache (username, is_premium, mojang_uuid, cached_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    ON DUPLICATE KEY UPDATE
                        is_premium = VALUES(is_premium),
                        mojang_uuid = VALUES(mojang_uuid),
                        cached_at = CURRENT_TIMESTAMP;
                  """
                : """
                    INSERT INTO mappleauth_cache (username, is_premium, mojang_uuid, cached_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(username) DO UPDATE SET
                        is_premium = excluded.is_premium,
                        mojang_uuid = excluded.mojang_uuid,
                        cached_at = CURRENT_TIMESTAMP;
                  """;

            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(upsertQuery)) {
                stmt.setString(1, username.toLowerCase());
                stmt.setInt(2, isOfficial ? 1 : 0);
                stmt.setString(3, mojangUuid != null ? mojangUuid.toString() : null);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error writing mappleauth_cache for: " + username, e);
            }
        }, dbExec());
    }
}

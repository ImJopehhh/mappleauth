package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

public class BedrockSyncRepository {

    public record BedrockLink(
            String bedrockXuid,
            String bedrockName,
            UUID javaUuid,
            String javaUsername,
            Timestamp linkedAt
    ) {}

    public record SyncToken(
            String token,
            String bedrockXuid,
            String bedrockName,
            String targetJavaName,
            UUID targetJavaUuid,
            Timestamp createdAt,
            Timestamp expiresAt
    ) {
        public SyncToken(
                String token,
                String bedrockXuid,
                String bedrockName,
                String targetJavaName,
                Timestamp createdAt,
                Timestamp expiresAt
        ) {
            this(token, bedrockXuid, bedrockName, targetJavaName, null, createdAt, expiresAt);
        }

        public boolean isExpired() {
            return expiresAt != null && System.currentTimeMillis() > expiresAt.getTime();
        }
    }

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public BedrockSyncRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public CompletableFuture<Optional<BedrockLink>> findLinkByXuid(String xuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT bedrock_xuid, bedrock_name, java_uuid, java_name, linked_at FROM mappleauth_links WHERE bedrock_xuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, xuid);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapLink(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying mappleauth_links by XUID: " + xuid, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Optional<BedrockLink>> findLinkByJavaUuid(UUID javaUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT bedrock_xuid, bedrock_name, java_uuid, java_name, linked_at FROM mappleauth_links WHERE java_uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapLink(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying mappleauth_links by Java UUID: " + javaUuid, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<List<BedrockLink>> getAllLinks() {
        return CompletableFuture.supplyAsync(() -> {
            List<BedrockLink> list = new ArrayList<>();
            String query = "SELECT bedrock_xuid, bedrock_name, java_uuid, java_name, linked_at FROM mappleauth_links;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query);
                 ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(mapLink(rs));
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error loading all mappleauth_links", e);
            }
            return list;
        }, dbExec());
    }

    public CompletableFuture<Void> linkAccounts(UUID javaUuid, String javaName, String bedrockXuid, String bedrockName) {
        return CompletableFuture.runAsync(() -> {
            String upsertQuery = databaseManager.isMySQL()
                    ? """
                        INSERT INTO mappleauth_links (bedrock_xuid, bedrock_name, java_uuid, java_name, linked_at)
                        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON DUPLICATE KEY UPDATE
                            bedrock_name = VALUES(bedrock_name),
                            java_uuid = VALUES(java_uuid),
                            java_name = VALUES(java_name),
                            linked_at = CURRENT_TIMESTAMP;
                      """
                    : """
                        INSERT INTO mappleauth_links (bedrock_xuid, bedrock_name, java_uuid, java_name, linked_at)
                        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(bedrock_xuid) DO UPDATE SET
                            bedrock_name = excluded.bedrock_name,
                            java_uuid = excluded.java_uuid,
                            java_name = excluded.java_name,
                            linked_at = CURRENT_TIMESTAMP;
                      """;

            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(upsertQuery)) {
                stmt.setString(1, bedrockXuid);
                stmt.setString(2, bedrockName);
                stmt.setString(3, javaUuid.toString());
                stmt.setString(4, javaName);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error linking accounts in mappleauth_links", e);
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> unlinkAccount(UUID javaUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_links WHERE java_uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUuid.toString());
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error unlinking account by Java UUID: " + javaUuid, e);
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> unlinkByXuid(String bedrockXuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_links WHERE bedrock_xuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, bedrockXuid);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error unlinking account by XUID: " + bedrockXuid, e);
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Integer> deleteConflictingLinksByJavaName(String javaUsername, UUID officialUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_links WHERE LOWER(java_name) = LOWER(?) AND java_uuid <> ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUsername);
                stmt.setString(2, officialUuid.toString());
                return stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error deleting conflicting links for Java username: " + javaUsername, e);
                return 0;
            }
        }, dbExec());
    }

    public CompletableFuture<Integer> deleteConflictingTokensByJavaName(String javaUsername, UUID officialUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_tokens WHERE LOWER(target_java_name) = LOWER(?) AND (target_java_uuid IS NULL OR target_java_uuid <> ?);";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUsername);
                stmt.setString(2, officialUuid.toString());
                return stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error deleting conflicting sync tokens for Java username: " + javaUsername, e);
                return 0;
            }
        }, dbExec());
    }

    public CompletableFuture<Void> saveToken(String token, String bedrockXuid, String bedrockName, String targetJavaName, Timestamp expiresAt) {
        return saveToken(token, bedrockXuid, bedrockName, targetJavaName, null, expiresAt);
    }

    public CompletableFuture<Void> saveToken(String token, String bedrockXuid, String bedrockName, String targetJavaName, UUID targetJavaUuid, Timestamp expiresAt) {
        return CompletableFuture.runAsync(() -> {
            String query = databaseManager.isMySQL()
                    ? """
                        INSERT INTO mappleauth_tokens (token, bedrock_xuid, bedrock_name, target_java_name, target_java_uuid, created_at, expires_at)
                        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
                        ON DUPLICATE KEY UPDATE
                            bedrock_xuid = VALUES(bedrock_xuid),
                            bedrock_name = VALUES(bedrock_name),
                            target_java_name = VALUES(target_java_name),
                            target_java_uuid = VALUES(target_java_uuid),
                            expires_at = VALUES(expires_at);
                      """
                    : """
                        INSERT INTO mappleauth_tokens (token, bedrock_xuid, bedrock_name, target_java_name, target_java_uuid, created_at, expires_at)
                        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
                        ON CONFLICT(token) DO UPDATE SET
                            bedrock_xuid = excluded.bedrock_xuid,
                            bedrock_name = excluded.bedrock_name,
                            target_java_name = excluded.target_java_name,
                            target_java_uuid = excluded.target_java_uuid,
                            expires_at = excluded.expires_at;
                      """;

            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, token);
                stmt.setString(2, bedrockXuid);
                stmt.setString(3, bedrockName);
                stmt.setString(4, targetJavaName);
                stmt.setString(5, targetJavaUuid != null ? targetJavaUuid.toString() : null);
                stmt.setTimestamp(6, expiresAt);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error saving sync token: " + token, e);
            }
        }, dbExec());
    }

    public CompletableFuture<Optional<SyncToken>> findToken(String token) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT token, bedrock_xuid, bedrock_name, target_java_name, target_java_uuid, created_at, expires_at FROM mappleauth_tokens WHERE token = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, token);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        String rawTargetUuid = rs.getString("target_java_uuid");
                        UUID targetUuid = null;
                        if (rawTargetUuid != null && !rawTargetUuid.isBlank()) {
                            try {
                                targetUuid = UUID.fromString(rawTargetUuid);
                            } catch (IllegalArgumentException ignored) {}
                        }
                        return Optional.of(new SyncToken(
                                rs.getString("token"),
                                rs.getString("bedrock_xuid"),
                                rs.getString("bedrock_name"),
                                rs.getString("target_java_name"),
                                targetUuid,
                                rs.getTimestamp("created_at"),
                                rs.getTimestamp("expires_at")
                        ));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying sync token: " + token, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Void> deleteToken(String token) {
        return CompletableFuture.runAsync(() -> {
            String query = "DELETE FROM mappleauth_tokens WHERE token = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, token);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error deleting sync token: " + token, e);
            }
        }, dbExec());
    }

    public CompletableFuture<Void> cleanExpiredTokens() {
        return CompletableFuture.runAsync(() -> {
            String query = "DELETE FROM mappleauth_tokens WHERE expires_at < CURRENT_TIMESTAMP;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error cleaning expired sync tokens", e);
            }
        }, dbExec());
    }

    private BedrockLink mapLink(ResultSet rs) throws SQLException {
        return new BedrockLink(
                rs.getString("bedrock_xuid"),
                rs.getString("bedrock_name"),
                UUID.fromString(rs.getString("java_uuid")),
                rs.getString("java_name"),
                rs.getTimestamp("linked_at")
        );
    }
}

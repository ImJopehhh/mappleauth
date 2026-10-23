package net.mapple.auth.database;

import net.mapple.auth.MappleAuth;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;

public class BedrockSyncRepository {

    private final MappleAuth plugin;
    private final DatabaseManager databaseManager;

    public record SyncToken(String token, UUID initiatorUuid, String initiatorType, long expiresAt) {
        public boolean isExpired() {
            return System.currentTimeMillis() > expiresAt;
        }
    }

    public record BedrockLink(int id, UUID javaUuid, String bedrockXuid, String bedrockName) {}

    public BedrockSyncRepository(MappleAuth plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    public CompletableFuture<Void> createSyncToken(String token, UUID initiatorUuid, String initiatorType, long expiresAt) {
        return CompletableFuture.runAsync(() -> {
            String upsertQuery = databaseManager.isMySQL()
                ? "INSERT INTO auth_sync_tokens (token, initiator_uuid, initiator_type, expires_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE initiator_uuid=VALUES(initiator_uuid), initiator_type=VALUES(initiator_type), expires_at=VALUES(expires_at);"
                : "INSERT INTO auth_sync_tokens (token, initiator_uuid, initiator_type, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT(token) DO UPDATE SET initiator_uuid=excluded.initiator_uuid, initiator_type=excluded.initiator_type, expires_at=excluded.expires_at;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(upsertQuery)) {
                stmt.setString(1, token);
                stmt.setString(2, initiatorUuid.toString());
                stmt.setString(3, initiatorType);
                stmt.setLong(4, expiresAt);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error creating sync token: " + token, e);
            }
        });
    }

    public CompletableFuture<Optional<SyncToken>> findSyncToken(String token) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT token, initiator_uuid, initiator_type, expires_at FROM auth_sync_tokens WHERE token = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, token);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        long expiresAt = rs.getLong("expires_at");
                        if (System.currentTimeMillis() <= expiresAt) {
                            return Optional.of(new SyncToken(
                                rs.getString("token"),
                                UUID.fromString(rs.getString("initiator_uuid")),
                                rs.getString("initiator_type"),
                                expiresAt
                            ));
                        }
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error reading sync token: " + token, e);
            }
            return Optional.empty();
        });
    }

    public CompletableFuture<Void> deleteSyncToken(String token) {
        return CompletableFuture.runAsync(() -> {
            String query = "DELETE FROM auth_sync_tokens WHERE token = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, token);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error deleting sync token: " + token, e);
            }
        });
    }

    public CompletableFuture<Void> linkAccounts(UUID javaUuid, String bedrockXuid, String bedrockName) {
        return CompletableFuture.runAsync(() -> {
            String upsertQuery = databaseManager.isMySQL()
                ? "INSERT INTO auth_bedrock_links (java_uuid, bedrock_xuid, bedrock_name) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE java_uuid=VALUES(java_uuid), bedrock_name=VALUES(bedrock_name);"
                : "INSERT INTO auth_bedrock_links (java_uuid, bedrock_xuid, bedrock_name) VALUES (?, ?, ?) ON CONFLICT(bedrock_xuid) DO UPDATE SET java_uuid=excluded.java_uuid, bedrock_name=excluded.bedrock_name;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(upsertQuery)) {
                stmt.setString(1, javaUuid.toString());
                stmt.setString(2, bedrockXuid);
                stmt.setString(3, bedrockName);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error linking bedrock accounts: " + bedrockXuid + " -> " + javaUuid, e);
            }
        });
    }

    public CompletableFuture<Boolean> unlinkAccount(UUID javaUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM auth_bedrock_links WHERE java_uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUuid.toString());
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error unlinking account: " + javaUuid, e);
                return false;
            }
        });
    }

    public CompletableFuture<Optional<UUID>> findLinkByBedrockXuid(String bedrockXuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT java_uuid FROM auth_bedrock_links WHERE bedrock_xuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, bedrockXuid);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(UUID.fromString(rs.getString("java_uuid")));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying link by XUID: " + bedrockXuid, e);
            }
            return Optional.empty();
        });
    }

    public CompletableFuture<Optional<BedrockLink>> findLinkByJavaUuid(UUID javaUuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT id, java_uuid, bedrock_xuid, bedrock_name FROM auth_bedrock_links WHERE java_uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, javaUuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(new BedrockLink(
                            rs.getInt("id"),
                            UUID.fromString(rs.getString("java_uuid")),
                            rs.getString("bedrock_xuid"),
                            rs.getString("bedrock_name")
                        ));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying link by Java UUID: " + javaUuid, e);
            }
            return Optional.empty();
        });
    }
}

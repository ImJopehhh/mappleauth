package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

public class AltRepository {

    public record AltRecord(
            UUID uuid,
            String username,
            AccountType accountType,
            boolean isOfficialLocked,
            String bedrockXuid,
            String matchedIp,
            Timestamp lastSeen
    ) {}

    public record AltExemption(
            int id,
            String targetType,
            String targetValue,
            String reason,
            String exemptedBy,
            Timestamp createdAt
    ) {}

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public AltRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public CompletableFuture<Void> recordLogin(UUID uuid, String ip) {
        return CompletableFuture.runAsync(() -> {
            if (uuid == null || ip == null || ip.trim().isEmpty()) return;
            boolean isMysql = databaseManager.isMySQL();
            String query = isMysql
                    ? "INSERT INTO mappleauth_ip_history (uuid, ip, first_seen, last_seen) VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) ON DUPLICATE KEY UPDATE last_seen = CURRENT_TIMESTAMP;"
                    : "INSERT INTO mappleauth_ip_history (uuid, ip, first_seen, last_seen) VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) ON CONFLICT(uuid, ip) DO UPDATE SET last_seen = CURRENT_TIMESTAMP;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, uuid.toString());
                stmt.setString(2, ip.trim());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error recording IP history for " + uuid + " (" + ip + "): " + e.getMessage());
            }
        }, dbExec());
    }

    public CompletableFuture<Integer> countAccountsByIp(String ip) {
        return CompletableFuture.supplyAsync(() -> {
            if (ip == null || ip.trim().isEmpty()) return 0;
            String query = "SELECT COUNT(DISTINCT uuid) FROM mappleauth_ip_history WHERE ip = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, ip.trim());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) return rs.getInt(1);
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error counting accounts for IP " + ip + ": " + e.getMessage());
            }
            return 0;
        }, dbExec());
    }

    public CompletableFuture<List<AltRecord>> findAccountsByIp(String ip) {
        return CompletableFuture.supplyAsync(() -> {
            List<AltRecord> list = new ArrayList<>();
            if (ip == null || ip.trim().isEmpty()) return list;
            String query = """
                SELECT u.uuid, u.username, u.account_type, u.is_official_locked, u.bedrock_xuid, h.ip, h.last_seen
                FROM mappleauth_ip_history h
                JOIN mappleauth_users u ON h.uuid = u.uuid
                WHERE h.ip = ?
                ORDER BY h.last_seen DESC;
                """;
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, ip.trim());
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) {
                        list.add(mapRecord(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error querying accounts by IP " + ip + ": " + e.getMessage());
            }
            return list;
        }, dbExec());
    }

    public CompletableFuture<List<AltRecord>> findAltsByUuid(UUID targetUuid) {
        return CompletableFuture.supplyAsync(() -> {
            List<AltRecord> list = new ArrayList<>();
            if (targetUuid == null) return list;
            String query = """
                SELECT DISTINCT u.uuid, u.username, u.account_type, u.is_official_locked, u.bedrock_xuid, h.ip, h.last_seen
                FROM mappleauth_ip_history h
                JOIN mappleauth_users u ON h.uuid = u.uuid
                WHERE h.ip IN (SELECT ip FROM mappleauth_ip_history WHERE uuid = ?)
                  AND u.uuid != ?
                ORDER BY h.last_seen DESC;
                """;
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, targetUuid.toString());
                stmt.setString(2, targetUuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) {
                        list.add(mapRecord(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error querying alts for UUID " + targetUuid + ": " + e.getMessage());
            }
            return list;
        }, dbExec());
    }

    public CompletableFuture<Boolean> isExempt(UUID uuid, String username, String ip) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT 1 FROM mappleauth_alt_exemptions WHERE target_value IN (?, ?, ?) LIMIT 1;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, uuid != null ? uuid.toString().toLowerCase() : "");
                stmt.setString(2, username != null ? username.toLowerCase() : "");
                stmt.setString(3, ip != null ? ip.trim() : "");
                try (ResultSet rs = stmt.executeQuery()) {
                    return rs.next();
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error checking alt exemption: " + e.getMessage());
            }
            return false;
        }, dbExec());
    }

    public CompletableFuture<Boolean> addExemption(String targetType, String targetValue, String reason, String exemptedBy) {
        return CompletableFuture.supplyAsync(() -> {
            boolean isMysql = databaseManager.isMySQL();
            String query = isMysql
                    ? "INSERT INTO mappleauth_alt_exemptions (target_type, target_value, reason, exempted_by, created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) ON DUPLICATE KEY UPDATE reason = ?, exempted_by = ?;"
                    : "INSERT INTO mappleauth_alt_exemptions (target_type, target_value, reason, exempted_by, created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(target_value) DO UPDATE SET reason = ?, exempted_by = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, targetType.toUpperCase());
                stmt.setString(2, targetValue.toLowerCase().trim());
                stmt.setString(3, reason);
                stmt.setString(4, exemptedBy);
                stmt.setString(5, reason);
                stmt.setString(6, exemptedBy);
                stmt.executeUpdate();
                return true;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error adding alt exemption: " + e.getMessage());
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> removeExemption(String targetValue) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_alt_exemptions WHERE target_value = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, targetValue.toLowerCase().trim());
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error removing alt exemption: " + e.getMessage());
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<List<AltExemption>> getExemptions() {
        return CompletableFuture.supplyAsync(() -> {
            List<AltExemption> list = new ArrayList<>();
            String query = "SELECT id, target_type, target_value, reason, exempted_by, created_at FROM mappleauth_alt_exemptions ORDER BY id DESC;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query);
                 ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    list.add(new AltExemption(
                            rs.getInt("id"),
                            rs.getString("target_type"),
                            rs.getString("target_value"),
                            rs.getString("reason"),
                            rs.getString("exempted_by"),
                            rs.getTimestamp("created_at")
                    ));
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error getting alt exemptions: " + e.getMessage());
            }
            return list;
        }, dbExec());
    }

    private AltRecord mapRecord(ResultSet rs) throws SQLException {
        UUID uuid = UUID.fromString(rs.getString("uuid"));
        String username = rs.getString("username");
        AccountType accountType;
        try {
            accountType = AccountType.valueOf(rs.getString("account_type"));
        } catch (Exception ignored) {
            accountType = AccountType.CRACK;
        }
        boolean isOfficialLocked = rs.getInt("is_official_locked") == 1;
        String xuid = rs.getString("bedrock_xuid");
        String ip = rs.getString("ip");
        Timestamp lastSeen = rs.getTimestamp("last_seen");
        return new AltRecord(uuid, username, accountType, isOfficialLocked, xuid, ip, lastSeen);
    }
}

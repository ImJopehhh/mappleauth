package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.sql.*;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

public class AuthRepository {

    private static final String SELECT_COLS = "uuid, username, account_type, password_hash, is_official_locked, bedrock_xuid, session_expiry, first_login, last_login, last_ip, tos_accepted";

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public AuthRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public CompletableFuture<Optional<AuthPlayer>> findByUuid(UUID uuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT " + SELECT_COLS + " FROM mappleauth_users WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, uuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSet(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying mappleauth_users by UUID: " + uuid, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Optional<AuthPlayer>> findByUsername(String username) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT " + SELECT_COLS + " FROM mappleauth_users WHERE LOWER(username) = LOWER(?) ORDER BY is_official_locked DESC, (account_type = 'OFFICIAL') DESC LIMIT 1;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, username);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSet(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying mappleauth_users by username: " + username, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Optional<AuthPlayer>> findByBedrockXuid(String xuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT " + SELECT_COLS + " FROM mappleauth_users WHERE bedrock_xuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, xuid);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapResultSet(rs));
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error querying mappleauth_users by XUID: " + xuid, e);
            }
            return Optional.empty();
        }, dbExec());
    }

    public CompletableFuture<Void> saveOrUpdate(AuthPlayer player) {
        return CompletableFuture.runAsync(() -> {
            String upsertQuery = databaseManager.isMySQL()
                ? """
                    INSERT INTO mappleauth_users (uuid, username, account_type, password_hash, is_official_locked, bedrock_xuid, session_expiry, first_login, last_login, last_ip, tos_accepted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON DUPLICATE KEY UPDATE
                        username = VALUES(username),
                        account_type = VALUES(account_type),
                        password_hash = VALUES(password_hash),
                        is_official_locked = VALUES(is_official_locked),
                        bedrock_xuid = VALUES(bedrock_xuid),
                        session_expiry = VALUES(session_expiry),
                        last_login = VALUES(last_login),
                        last_ip = VALUES(last_ip),
                        tos_accepted = GREATEST(tos_accepted, VALUES(tos_accepted));
                  """
                : """
                    INSERT INTO mappleauth_users (uuid, username, account_type, password_hash, is_official_locked, bedrock_xuid, session_expiry, first_login, last_login, last_ip, tos_accepted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(uuid) DO UPDATE SET
                        username = excluded.username,
                        account_type = excluded.account_type,
                        password_hash = excluded.password_hash,
                        is_official_locked = excluded.is_official_locked,
                        bedrock_xuid = excluded.bedrock_xuid,
                        session_expiry = excluded.session_expiry,
                        last_login = excluded.last_login,
                        last_ip = excluded.last_ip,
                        tos_accepted = MAX(mappleauth_users.tos_accepted, excluded.tos_accepted);
                  """;

            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(upsertQuery)) {
                stmt.setString(1, player.getUuid().toString());
                stmt.setString(2, player.getUsername());
                stmt.setString(3, player.getAccountType().name());
                stmt.setString(4, player.getPasswordHash());
                stmt.setInt(5, player.isOfficialLocked() ? 1 : 0);
                stmt.setString(6, player.getBedrockXuid());
                stmt.setTimestamp(7, player.getSessionExpiry());
                stmt.setTimestamp(8, player.getFirstLogin() != null ? player.getFirstLogin() : new Timestamp(System.currentTimeMillis()));
                stmt.setTimestamp(9, player.getLastLogin() != null ? player.getLastLogin() : new Timestamp(System.currentTimeMillis()));
                stmt.setString(10, player.getLastIp());
                stmt.setInt(11, player.isTosAccepted() ? 1 : 0);
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error saving/updating mappleauth_users for: " + player.getUsername(), e);
            }
        }, dbExec());
    }

    public CompletableFuture<Void> updatePassword(UUID uuid, String passwordHash) {
        return CompletableFuture.runAsync(() -> {
            String query = "UPDATE mappleauth_users SET password_hash = ? WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, passwordHash);
                stmt.setString(2, uuid.toString());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error updating password for: " + uuid, e);
            }
        }, dbExec());
    }

    public CompletableFuture<Void> updateSessionExpiry(UUID uuid, String ip, Timestamp sessionExpiry) {
        return CompletableFuture.runAsync(() -> {
            String query = "UPDATE mappleauth_users SET session_expiry = ?, last_ip = ?, last_login = CURRENT_TIMESTAMP WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setTimestamp(1, sessionExpiry);
                stmt.setString(2, ip);
                stmt.setString(3, uuid.toString());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error updating session expiry for: " + uuid, e);
            }
        }, dbExec());
    }

    public CompletableFuture<Void> clearSession(UUID uuid) {
        return updateSessionExpiry(uuid, null, null);
    }

    public CompletableFuture<Void> setOfficialLocked(UUID uuid, boolean locked) {
        return CompletableFuture.runAsync(() -> {
            String query = "UPDATE mappleauth_users SET is_official_locked = ? WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setInt(1, locked ? 1 : 0);
                stmt.setString(2, uuid.toString());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error updating is_official_locked for: " + uuid, e);
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> setOfficialLockedByUsername(String username, boolean locked) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "UPDATE mappleauth_users SET is_official_locked = ?, account_type = 'OFFICIAL' WHERE LOWER(username) = LOWER(?);";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setInt(1, locked ? 1 : 0);
                stmt.setString(2, username);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error updating is_official_locked by username: " + username, e);
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> deleteByUsername(String username) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "DELETE FROM mappleauth_users WHERE LOWER(username) = LOWER(?);";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, username);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error deleting user: " + username, e);
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Boolean> isTosAccepted(UUID uuid) {
        return CompletableFuture.supplyAsync(() -> {
            String query = "SELECT tos_accepted FROM mappleauth_users WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setString(1, uuid.toString());
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return rs.getInt("tos_accepted") == 1;
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error checking tos_accepted for: " + uuid, e);
            }
            return false;
        }, dbExec());
    }

    public CompletableFuture<Void> setTosAccepted(UUID uuid, boolean accepted) {
        return CompletableFuture.runAsync(() -> {
            String query = "UPDATE mappleauth_users SET tos_accepted = ? WHERE uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(query)) {
                stmt.setInt(1, accepted ? 1 : 0);
                stmt.setString(2, uuid.toString());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Error updating tos_accepted for: " + uuid, e);
            }
        }, dbExec());
    }

    /**
     * Counts stored accounts grouped by {@link AccountType} for metrics aggregation.
     * Returns an empty map if the database is locked down or unreachable.
     */
    public Map<AccountType, Integer> countAccountTypesBlocking() {
        Map<AccountType, Integer> counts = new EnumMap<>(AccountType.class);
        if (databaseManager == null || databaseManager.isLockdownMode()) {
            return counts;
        }
        String query = "SELECT account_type, COUNT(*) AS total FROM mappleauth_users GROUP BY account_type;";
        try (Connection conn = databaseManager.getConnection();
             PreparedStatement stmt = conn.prepareStatement(query);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                String rawType = rs.getString("account_type");
                long total = rs.getLong("total");
                if (rawType == null || total <= 0L) {
                    continue;
                }
                AccountType type = AccountType.fromString(rawType);
                int clamped = (int) Math.min(Integer.MAX_VALUE, total);
                counts.merge(type, clamped, (a, b) -> (int) Math.min(Integer.MAX_VALUE, (long) a + b));
            }
        } catch (SQLException e) {
            plugin.getLogger().log(Level.WARNING, "Failed counting registered accounts for metrics", e);
        }
        return counts;
    }

    private AuthPlayer mapResultSet(ResultSet rs) throws SQLException {
        UUID uuid = UUID.fromString(rs.getString("uuid"));
        String username = rs.getString("username");
        AccountType accountType = AccountType.fromString(rs.getString("account_type"));
        String passwordHash = rs.getString("password_hash");
        boolean officialLocked = rs.getInt("is_official_locked") == 1;
        String bedrockXuid = rs.getString("bedrock_xuid");
        Timestamp sessionExpiry = rs.getTimestamp("session_expiry");
        Timestamp firstLogin = rs.getTimestamp("first_login");
        Timestamp lastLogin = rs.getTimestamp("last_login");
        String lastIp = rs.getString("last_ip");
        boolean tosAccepted = rs.getInt("tos_accepted") == 1;
        return new AuthPlayer(uuid, username, accountType, passwordHash, officialLocked, bedrockXuid, sessionExpiry, firstLogin, lastLogin, lastIp, tosAccepted);
    }
}

package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

/**
 * JDBC repository for single-use temporary password reset codes in {@code mappleauth_reset_codes}.
 * Codes are stored as SHA-256 hashes and consumed atomically to prevent reuse races.
 */
public class PasswordResetRepository {

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public PasswordResetRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public static String hashCode(String rawCode) {
        if (rawCode == null) {
            return "";
        }
        String normalized = rawCode.trim().toUpperCase(Locale.ROOT);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(normalized.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public CompletableFuture<Boolean> saveResetCode(
            UUID targetUuid,
            String targetUsername,
            String rawCode,
            UUID actorUuid,
            String actorName,
            long expirySeconds
    ) {
        return CompletableFuture.supplyAsync(() -> {
            String codeHash = hashCode(rawCode);
            Instant now = Instant.now();
            Timestamp createdAt = Timestamp.from(now);
            Timestamp expiresAt = Timestamp.from(now.plusSeconds(Math.max(1L, expirySeconds)));

            String sql = databaseManager.isMySQL()
                    ? """
                      INSERT INTO mappleauth_reset_codes (target_uuid, target_username, code_hash, created_by_uuid, created_by_name, created_at, expires_at)
                      VALUES (?, ?, ?, ?, ?, ?, ?)
                      ON DUPLICATE KEY UPDATE
                          target_username = VALUES(target_username),
                          code_hash = VALUES(code_hash),
                          created_by_uuid = VALUES(created_by_uuid),
                          created_by_name = VALUES(created_by_name),
                          created_at = VALUES(created_at),
                          expires_at = VALUES(expires_at);
                      """
                    : """
                      INSERT INTO mappleauth_reset_codes (target_uuid, target_username, code_hash, created_by_uuid, created_by_name, created_at, expires_at)
                      VALUES (?, ?, ?, ?, ?, ?, ?)
                      ON CONFLICT(target_uuid) DO UPDATE SET
                          target_username = excluded.target_username,
                          code_hash = excluded.code_hash,
                          created_by_uuid = excluded.created_by_uuid,
                          created_by_name = excluded.created_by_name,
                          created_at = excluded.created_at,
                          expires_at = excluded.expires_at;
                      """;

            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, targetUuid.toString());
                stmt.setString(2, targetUsername);
                stmt.setString(3, codeHash);
                stmt.setString(4, actorUuid != null ? actorUuid.toString() : null);
                stmt.setString(5, actorName != null ? actorName : "CONSOLE");
                stmt.setTimestamp(6, createdAt);
                stmt.setTimestamp(7, expiresAt);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Failed saving reset code for " + targetUsername, e);
                return false;
            }
        }, dbExec());
    }

    /**
     * Atomically verifies and consumes an active, unexpired reset code for {@code targetUuid}.
     */
    public CompletableFuture<Boolean> consumeValidCode(UUID targetUuid, String rawCode) {
        return CompletableFuture.supplyAsync(() -> {
            if (targetUuid == null || rawCode == null || rawCode.isBlank()) {
                return false;
            }
            String codeHash = hashCode(rawCode);
            Timestamp now = Timestamp.from(Instant.now());

            String sql = "DELETE FROM mappleauth_reset_codes WHERE target_uuid = ? AND code_hash = ? AND expires_at >= ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, targetUuid.toString());
                stmt.setString(2, codeHash);
                stmt.setTimestamp(3, now);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                plugin.getLogger().log(Level.SEVERE, "Failed verifying reset code for " + targetUuid, e);
                return false;
            }
        }, dbExec());
    }

    public CompletableFuture<Void> deleteByTarget(UUID targetUuid) {
        if (targetUuid == null) {
            return CompletableFuture.completedFuture(null);
        }
        return CompletableFuture.runAsync(() -> {
            String sql = "DELETE FROM mappleauth_reset_codes WHERE target_uuid = ?;";
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, targetUuid.toString());
                stmt.executeUpdate();
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Failed deleting reset code for " + targetUuid, e);
            }
        }, dbExec());
    }

    public void pruneExpired() {
        if (databaseManager.isLockdownMode()) {
            return;
        }
        String sql = "DELETE FROM mappleauth_reset_codes WHERE expires_at < ?;";
        try (Connection conn = databaseManager.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setTimestamp(1, Timestamp.from(Instant.now()));
            stmt.executeUpdate();
        } catch (SQLException ignored) {
        }
    }
}

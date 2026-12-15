package net.mappleproject.mappleauth.database;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.logging.Level;

/**
 * JDBC persistence layer for {@code mappleauth_activity_logs} supporting MySQL and SQLite
 * with bounded multi-row batch inserts, keyset-safe chunked pruning, and index-backed filtering.
 */
public class ActivityLogRepository {

    public static final int MAX_INSERT_CHUNK_ROWS = 100; // 8 columns * 100 rows = 800 bind vars (< SQLite 999 limit)
    public static final int DEFAULT_PRUNE_CHUNK_SIZE = 500;
    public static final DateTimeFormatter DATETIME_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public record ActivityLogEntry(
            long id,
            LocalDateTime eventDateTime,
            ActivityEventType eventType,
            UUID playerUuid,
            String playerName,
            UUID actorUuid,
            String actorName,
            String ipAddress,
            String detail
    ) {}

    public record ActivityLogPage(
            List<ActivityLogEntry> entries,
            int page,
            boolean hasNextPage
    ) {}

    private final PlatformAdapter plugin;
    private final DatabaseManager databaseManager;

    public ActivityLogRepository(PlatformAdapter plugin, DatabaseManager databaseManager) {
        this.plugin = plugin;
        this.databaseManager = databaseManager;
    }

    private Executor dbExec() {
        return PluginExecutors.safeDbExecutor(plugin);
    }

    public void insertBatch(List<ActivityLogEntry> batch) {
        if (batch == null || batch.isEmpty() || databaseManager.isLockdownMode()) {
            return;
        }

        try (Connection conn = databaseManager.getConnection()) {
            boolean originalAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                for (int start = 0; start < batch.size(); start += MAX_INSERT_CHUNK_ROWS) {
                    int end = Math.min(batch.size(), start + MAX_INSERT_CHUNK_ROWS);
                    executeInsertChunk(conn, batch.subList(start, end));
                }
                conn.commit();
            } catch (SQLException e) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                throw e;
            } finally {
                try {
                    conn.setAutoCommit(originalAutoCommit);
                } catch (SQLException ignored) {
                }
            }
        } catch (SQLException e) {
            plugin.getLogger().log(Level.WARNING, "Failed inserting activity log batch (" + batch.size() + " rows): " + e.getMessage());
        }
    }

    private void executeInsertChunk(Connection conn, List<ActivityLogEntry> chunk) throws SQLException {
        StringBuilder sql = new StringBuilder(
                "INSERT INTO mappleauth_activity_logs " +
                "(event_datetime, event_type, player_uuid, player_name, actor_uuid, actor_name, ip_address, detail) VALUES "
        );
        for (int i = 0; i < chunk.size(); i++) {
            if (i > 0) {
                sql.append(',');
            }
            sql.append("(?,?,?,?,?,?,?,?)");
        }
        sql.append(';');

        try (PreparedStatement stmt = conn.prepareStatement(sql.toString())) {
            int idx = 1;
            for (ActivityLogEntry entry : chunk) {
                stmt.setString(idx++, DATETIME_FORMATTER.format(entry.eventDateTime()));
                stmt.setString(idx++, entry.eventType().name());
                stmt.setString(idx++, entry.playerUuid() != null ? entry.playerUuid().toString() : null);
                stmt.setString(idx++, entry.playerName());
                stmt.setString(idx++, entry.actorUuid() != null ? entry.actorUuid().toString() : null);
                stmt.setString(idx++, entry.actorName());
                stmt.setString(idx++, entry.ipAddress());
                stmt.setString(idx++, entry.detail());
            }
            stmt.executeUpdate();
        }
    }

    public CompletableFuture<ActivityLogPage> queryLogs(
            String targetOrAll,
            UUID targetUuid,
            List<ActivityEventType> events,
            int page,
            int pageSize
    ) {
        int safePage = Math.max(1, page);
        int safePageSize = Math.max(1, Math.min(25, pageSize));
        int offset = (safePage - 1) * safePageSize;

        return CompletableFuture.supplyAsync(() -> {
            if (databaseManager.isLockdownMode()) {
                return new ActivityLogPage(List.of(), safePage, false);
            }

            StringBuilder sql = new StringBuilder(
                    "SELECT id, event_datetime, event_type, player_uuid, player_name, actor_uuid, actor_name, ip_address, detail " +
                    "FROM mappleauth_activity_logs WHERE 1=1"
            );
            List<Object> params = new ArrayList<>();

            if (targetUuid != null) {
                sql.append(" AND (player_uuid = ? OR actor_uuid = ?)");
                String uuidStr = targetUuid.toString();
                params.add(uuidStr);
                params.add(uuidStr);
            } else if (targetOrAll != null && !targetOrAll.isBlank()
                    && !targetOrAll.equalsIgnoreCase("all") && !targetOrAll.equals("*")) {
                sql.append(" AND (LOWER(player_name) = LOWER(?) OR LOWER(actor_name) = LOWER(?))");
                params.add(targetOrAll.trim());
                params.add(targetOrAll.trim());
            }

            if (events != null && !events.isEmpty()) {
                sql.append(" AND event_type IN (");
                for (int i = 0; i < events.size(); i++) {
                    if (i > 0) {
                        sql.append(',');
                    }
                    sql.append('?');
                    params.add(events.get(i).name());
                }
                sql.append(')');
            }

            sql.append(" ORDER BY event_datetime DESC, id DESC LIMIT ? OFFSET ?;");
            params.add(safePageSize + 1);
            params.add(offset);

            List<ActivityLogEntry> rows = new ArrayList<>(safePageSize + 1);
            try (Connection conn = databaseManager.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql.toString())) {
                for (int i = 0; i < params.size(); i++) {
                    Object param = params.get(i);
                    if (param instanceof Integer intVal) {
                        stmt.setInt(i + 1, intVal);
                    } else {
                        stmt.setString(i + 1, String.valueOf(param));
                    }
                }
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) {
                        ActivityLogEntry entry = mapRow(rs);
                        if (entry != null) {
                            rows.add(entry);
                        }
                    }
                }
            } catch (SQLException e) {
                plugin.getLogger().log(Level.WARNING, "Error querying mappleauth_activity_logs: " + e.getMessage());
            }

            boolean hasNext = rows.size() > safePageSize;
            List<ActivityLogEntry> pageRows = hasNext ? List.copyOf(rows.subList(0, safePageSize)) : List.copyOf(rows);
            return new ActivityLogPage(pageRows, safePage, hasNext);
        }, dbExec());
    }

    public int pruneChunk(LocalDateTime cutoffDateTime, int maxRows, int chunkSize) {
        if (databaseManager.isLockdownMode()) {
            return 0;
        }
        int safeChunk = Math.max(50, Math.min(2000, chunkSize));
        int deleted = 0;

        try (Connection conn = databaseManager.getConnection()) {
            if (cutoffDateTime != null) {
                String cutoffStr = DATETIME_FORMATTER.format(cutoffDateTime);
                String deleteExpiredSql = databaseManager.isMySQL()
                        ? "DELETE FROM mappleauth_activity_logs WHERE event_datetime < ? ORDER BY id ASC LIMIT ?;"
                        : "DELETE FROM mappleauth_activity_logs WHERE id IN (SELECT id FROM mappleauth_activity_logs WHERE event_datetime < ? ORDER BY id ASC LIMIT ?);";
                try (PreparedStatement stmt = conn.prepareStatement(deleteExpiredSql)) {
                    stmt.setString(1, cutoffStr);
                    stmt.setInt(2, safeChunk);
                    deleted += stmt.executeUpdate();
                }
            }

            if (maxRows > 0) {
                Long cutoffId = findIdAtOffset(conn, maxRows - 1);
                if (cutoffId != null) {
                    String deleteOverflowSql = databaseManager.isMySQL()
                            ? "DELETE FROM mappleauth_activity_logs WHERE id < ? ORDER BY id ASC LIMIT ?;"
                            : "DELETE FROM mappleauth_activity_logs WHERE id IN (SELECT id FROM mappleauth_activity_logs WHERE id < ? ORDER BY id ASC LIMIT ?);";
                    try (PreparedStatement stmt = conn.prepareStatement(deleteOverflowSql)) {
                        stmt.setLong(1, cutoffId);
                        stmt.setInt(2, safeChunk);
                        deleted += stmt.executeUpdate();
                    }
                }
            }
        } catch (SQLException e) {
            plugin.getLogger().log(Level.WARNING, "Error pruning mappleauth_activity_logs: " + e.getMessage());
        }
        return deleted;
    }

    private Long findIdAtOffset(Connection conn, int offset) throws SQLException {
        String sql = "SELECT id FROM mappleauth_activity_logs ORDER BY id DESC LIMIT 1 OFFSET ?;";
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setInt(1, Math.max(0, offset));
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getLong("id");
                }
            }
        }
        return null;
    }

    private ActivityLogEntry mapRow(ResultSet rs) throws SQLException {
        OptionalEvent parsedType = OptionalEvent.parse(rs.getString("event_type"));
        if (parsedType.value == null) {
            return null;
        }
        String rawDt = rs.getString("event_datetime");
        LocalDateTime dt;
        try {
            dt = LocalDateTime.parse(rawDt, DATETIME_FORMATTER);
        } catch (Exception ignored) {
            dt = LocalDateTime.now();
        }
        return new ActivityLogEntry(
                rs.getLong("id"),
                dt,
                parsedType.value,
                parseUuid(rs.getString("player_uuid")),
                rs.getString("player_name"),
                parseUuid(rs.getString("actor_uuid")),
                rs.getString("actor_name"),
                rs.getString("ip_address"),
                rs.getString("detail")
        );
    }

    private static UUID parseUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(raw.trim());
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private record OptionalEvent(ActivityEventType value) {
        static OptionalEvent parse(String raw) {
            return new OptionalEvent(ActivityEventType.fromToken(raw).orElse(null));
        }
    }
}

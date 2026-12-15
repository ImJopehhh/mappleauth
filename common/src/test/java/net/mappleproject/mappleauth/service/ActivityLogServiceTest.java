package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.ActivityLogRepository;
import net.mappleproject.mappleauth.database.ActivityLogRepository.ActivityLogEntry;
import net.mappleproject.mappleauth.database.ActivityLogRepository.ActivityLogPage;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class ActivityLogServiceTest {

    @Test
    void parseLogQuerySupportsTargetUpToFiveEventsAndPagination() {
        ActivityLogService.ParsedLogQuery q1 = ActivityLogService.parseLogQuery(
                new String[]{"Joselyz", "REGISTER", "TOS_ACCEPT", "LOGIN", "LOGOUT", "PASSWORD_FAIL_ATTEMPT", "2"}
        );
        assertEquals("Joselyz", q1.targetToken());
        assertNull(q1.targetUuid());
        assertEquals(5, q1.events().size());
        assertEquals(2, q1.page());

        UUID uuid = UUID.randomUUID();
        ActivityLogService.ParsedLogQuery qUuid = ActivityLogService.parseLogQuery(
                new String[]{uuid.toString(), "SJB_LOGIN", "SJB_SESSION_TAKEOVER", "page:3"}
        );
        assertEquals(uuid, qUuid.targetUuid());
        assertEquals(List.of(ActivityEventType.SJB_LOGIN, ActivityEventType.SJB_SESSION_TAKEOVER), qUuid.events());
        assertEquals(3, qUuid.page());

        assertThrows(IllegalArgumentException.class, () -> ActivityLogService.parseLogQuery(
                new String[]{"Joselyz", "LOGIN", "LOGOUT", "REGISTER", "TOS_ACCEPT", "PASSWORD_CHANGE", "SJB_LOGIN"}
        ), "More than 5 events must be rejected");

        assertThrows(IllegalArgumentException.class, () -> ActivityLogService.parseLogQuery(
                new String[]{"Joselyz", "NOT_A_REAL_EVENT"}
        ), "Unknown event token must be rejected");
    }

    @Test
    void formatLogLineHidesUuidAvoidsParenthesesAndEscapesMiniMessageTags() {
        UUID playerUuid = UUID.randomUUID();
        UUID adminUuid = UUID.randomUUID();
        LocalDateTime now = LocalDateTime.of(2026, 12, 15, 18, 30, 45);

        ActivityLogEntry sjbEntry = new ActivityLogEntry(
                1L, now, ActivityEventType.SJB_SESSION_TAKEOVER,
                playerUuid, "Joselyz", null, null, "127.0.0.1", "Java took over Bedrock"
        );
        String renderedSjb = ActivityLogService.formatLogLine(sjbEntry);
        assertFalse(renderedSjb.contains(playerUuid.toString()), "Chat line must NOT show UUID");
        assertFalse(renderedSjb.contains("(") || renderedSjb.contains(")"), "Chat line must avoid parentheses");
        assertTrue(renderedSjb.contains("Joselyz"));
        assertTrue(renderedSjb.contains("SJB_SESSION_TAKEOVER"));
        assertTrue(renderedSjb.contains("2026-12-15 18:30:45"));

        ActivityLogEntry adminEntry = new ActivityLogEntry(
                2L, now, ActivityEventType.ADMIN_LOCK,
                playerUuid, "Joselyz", adminUuid, "<click:run_command:/op>EvilAdmin</click>", "10.0.0.1", "Locked"
        );
        String renderedAdmin = ActivityLogService.formatLogLine(adminEntry);
        assertFalse(renderedAdmin.contains(playerUuid.toString()));
        assertFalse(renderedAdmin.contains(adminUuid.toString()));
        assertFalse(renderedAdmin.contains("<aqua><click:"), "Dynamic tags must be escaped: " + renderedAdmin);
        assertTrue(renderedAdmin.contains("\\<click:run_command:/op>"));
        assertFalse(ChatUI.escapeMiniMessage("<hover:show_text:x>").contains("<hover:\\<") || !ChatUI.escapeMiniMessage("<hover:show_text:x>").startsWith("\\<hover:"));
    }

    @Test
    void batchFlushChunksUnderSqliteLimitEnforcesQueueCapAndSuppressesDuplicateQuitLogout() {
        PlatformAdapter platform = testPlatform(true, 30, 150000, 2, 100);
        DatabaseManager db = new DatabaseManager(platform);
        List<ActivityLogEntry> persisted = new ArrayList<>();
        List<Integer> chunkSizes = new ArrayList<>();
        List<Integer> pruneLimits = new ArrayList<>();

        ActivityLogRepository repo = new ActivityLogRepository(platform, db) {
            @Override
            public void insertBatch(List<ActivityLogEntry> batch) {
                chunkSizes.add(batch.size());
                persisted.addAll(batch);
            }

            @Override
            public CompletableFuture<ActivityLogPage> queryLogs(String targetOrAll, UUID targetUuid, List<ActivityEventType> events, int page, int pageSize) {
                return CompletableFuture.completedFuture(new ActivityLogPage(List.of(), page, false));
            }

            @Override
            public int pruneChunk(LocalDateTime cutoffDateTime, int maxRows, int chunkSize) {
                pruneLimits.add(maxRows);
                return 0;
            }
        };

        ActivityLogService service = new ActivityLogService(platform, repo);
        UUID u1 = UUID.randomUUID();

        // Enqueue 150 events (queue cap is 100 -> oldest accepted up to 100, extras dropped gracefully)
        for (int i = 0; i < 150; i++) {
            service.log(ActivityEventType.LOGIN, u1, "Player" + i, null, null, "127.0.0.1", "CRACK");
        }
        service.flushNow();

        assertEquals(100, persisted.size(), "Queue cap must bound buffered events to max-queue-size=100");
        assertTrue(chunkSizes.stream().allMatch(sz -> sz <= ActivityLogRepository.MAX_INSERT_CHUNK_ROWS),
                "Each SQL chunk must stay within MAX_INSERT_CHUNK_ROWS");

        // Skip-quit-logout anti-double-log check
        service.markSkipQuitLogout(u1);
        assertTrue(service.consumeSkipQuitLogout(u1));
        assertFalse(service.consumeSkipQuitLogout(u1));

        service.runMaintenanceNow();
        assertEquals(List.of(150000), pruneLimits);
        service.flushAndShutdown();
    }

    private PlatformAdapter testPlatform(boolean enabled, int retentionDays, int maxRows, int flushSec, int maxQueue) {
        PluginConfig config = new PluginConfig() {
            @Override public void reload() {}
            @Override public boolean getBoolean(String path, boolean def) {
                return "database.activity-log.enabled".equals(path) ? enabled : def;
            }
            @Override public int getInt(String path, int def) {
                return switch (path) {
                    case "database.activity-log.retention-days" -> retentionDays;
                    case "database.activity-log.max-rows" -> maxRows;
                    case "database.activity-log.batch-flush-seconds" -> flushSec;
                    case "database.activity-log.max-queue-size" -> maxQueue;
                    default -> def;
                };
            }
            @Override public long getLong(String path, long def) { return def; }
            @Override public String getString(String path, String def) { return def; }
            @Override public List<String> getStringList(String path) { return List.of(); }
        };
        return new PlatformAdapter() {
            private final Logger logger = Logger.getLogger("ActivityLogServiceTest");
            @Override public Logger getLogger() { return logger; }
            @Override public Path getDataDirectory() { return Path.of("."); }
            @Override public PluginConfig getConfig() { return config; }
            @Override public PluginExecutors getExecutors() { return null; }
            @Override public boolean isProxy() { return false; }
            @Override public boolean isPluginEnabled(String pluginName) { return false; }
            @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
            @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
            @Override public Collection<PlatformPlayer> getOnlinePlayers() { return List.of(); }
            @Override public void runAsync(Runnable task) { task.run(); }
            @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) { return () -> {}; }
            @Override public void broadcastWithPermission(String permission, String miniMessage) {}
            @Override public void debug(String subPrefix, String message) {}
        };
    }
}

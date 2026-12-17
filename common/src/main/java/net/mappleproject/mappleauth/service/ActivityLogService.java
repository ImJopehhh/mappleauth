package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.ActivityLogRepository;
import net.mappleproject.mappleauth.database.ActivityLogRepository.ActivityLogEntry;
import net.mappleproject.mappleauth.database.ActivityLogRepository.ActivityLogPage;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Coordinates bounded async batch writing, periodic chunked retention pruning,
 * quit-logout deduplication, and sanitized admin log querying.
 */
public class ActivityLogService {

    public static final int MAX_EVENTS_FILTER = 5;
    public static final int DEFAULT_PAGE_SIZE = 10;
    private static final int MAX_FLUSH_PER_CYCLE = 300;
    private static final long SKIP_QUIT_TTL_MILLIS = 15_000L;

    public record ParsedLogQuery(
            String targetToken,
            UUID targetUuid,
            List<ActivityEventType> events,
            int page
    ) {}

    private final PlatformAdapter plugin;
    private final ActivityLogRepository repository;
    private final ConcurrentLinkedQueue<ActivityLogEntry> queue = new ConcurrentLinkedQueue<>();
    private final AtomicInteger queueSize = new AtomicInteger(0);
    private final AtomicBoolean flushing = new AtomicBoolean(false);
    private final AtomicBoolean pruning = new AtomicBoolean(false);
    private final AtomicLong lastOverflowWarnAt = new AtomicLong(0L);
    private final Map<UUID, Long> skipQuitLogoutUuids = new ConcurrentHashMap<>();

    private volatile boolean enabled = true;
    private volatile int retentionDays = 30;
    private volatile int maxRows = 150_000;
    private volatile int maxQueueSize = 2000;

    private final CancellableTask flushTask;
    private final CancellableTask maintenanceTask;

    public ActivityLogService(PlatformAdapter plugin, ActivityLogRepository repository) {
        this.plugin = plugin;
        this.repository = repository;
        reload();

        int flushSeconds = Math.max(1, Math.min(30, plugin.getConfig().getInt("database.activity-log.batch-flush-seconds", 2)));
        this.flushTask = plugin.runAsyncTimer(this::flushNowAsync, flushSeconds, flushSeconds);
        this.maintenanceTask = plugin.runAsyncTimer(this::runMaintenanceAsync, 30L, 1800L);
    }

    public void reload() {
        PluginConfig cfg = plugin.getConfig();
        this.enabled = cfg.getBoolean("database.activity-log.enabled", true);
        this.retentionDays = Math.max(0, cfg.getInt("database.activity-log.retention-days", 30));
        this.maxRows = Math.max(0, cfg.getInt("database.activity-log.max-rows", 150_000));
        this.maxQueueSize = Math.max(100, Math.min(20_000, cfg.getInt("database.activity-log.max-queue-size", 2000)));
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void markSkipQuitLogout(UUID uuid) {
        if (uuid != null) {
            skipQuitLogoutUuids.put(uuid, System.currentTimeMillis());
        }
    }

    public boolean consumeSkipQuitLogout(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        Long ts = skipQuitLogoutUuids.remove(uuid);
        return ts != null && (System.currentTimeMillis() - ts) <= SKIP_QUIT_TTL_MILLIS;
    }

    public void log(
            ActivityEventType type,
            UUID playerUuid,
            String playerName,
            UUID actorUuid,
            String actorName,
            String ipAddress,
            String detail
    ) {
        if (!enabled || type == null) {
            return;
        }

        int current = queueSize.get();
        if (current >= maxQueueSize) {
            long now = System.currentTimeMillis();
            long prev = lastOverflowWarnAt.get();
            if ((now - prev) >= 30_000L && lastOverflowWarnAt.compareAndSet(prev, now)) {
                plugin.getLogger().warning("[ActivityLog] In-memory buffer full (" + maxQueueSize + "); dropping excess log events to protect server memory.");
            }
            return;
        }

        String safePlayer = sanitizeSingleLine(playerName, 32, "SYSTEM");
        String safeActor = actorName != null ? sanitizeSingleLine(actorName, 32, null) : null;
        String safeIp = ipAddress != null ? sanitizeSingleLine(ipAddress, 45, null) : null;
        String safeDetail = detail != null ? sanitizeSingleLine(detail, 200, null) : null;

        queue.offer(new ActivityLogEntry(
                0L,
                LocalDateTime.now(),
                type,
                playerUuid,
                safePlayer,
                actorUuid,
                safeActor,
                safeIp,
                safeDetail
        ));
        queueSize.incrementAndGet();
    }

    public void logAdmin(
            PlatformCommandSender actor,
            ActivityEventType type,
            UUID targetUuid,
            String targetName,
            String detail
    ) {
        UUID actorUuid = (actor instanceof PlatformPlayer p) ? p.getUniqueId() : null;
        String actorName = (actor instanceof PlatformPlayer p) ? p.getName() : "CONSOLE";
        String actorIp = (actor instanceof PlatformPlayer p) ? p.getIp() : "LOCAL";
        log(type, targetUuid, targetName != null ? targetName : "SYSTEM", actorUuid, actorName, actorIp, detail);
    }

    private void flushNowAsync() {
        CompletableFuture.runAsync(this::flushNow, PluginExecutors.safeDbExecutor(plugin));
    }

    public void flushNow() {
        if (!flushing.compareAndSet(false, true)) {
            return;
        }
        try {
            List<ActivityLogEntry> batch = new ArrayList<>(Math.min(MAX_FLUSH_PER_CYCLE, Math.max(16, queueSize.get())));
            while (batch.size() < MAX_FLUSH_PER_CYCLE) {
                ActivityLogEntry next = queue.poll();
                if (next == null) {
                    break;
                }
                queueSize.decrementAndGet();
                batch.add(next);
            }
            if (!batch.isEmpty()) {
                repository.insertBatch(batch);
            }
        } finally {
            flushing.set(false);
        }
    }

    private void runMaintenanceAsync() {
        CompletableFuture.runAsync(this::runMaintenanceNow, PluginExecutors.safeDbExecutor(plugin));
    }

    public void runMaintenanceNow() {
        long cutoffSkip = System.currentTimeMillis() - SKIP_QUIT_TTL_MILLIS;
        skipQuitLogoutUuids.entrySet().removeIf(e -> e.getValue() < cutoffSkip);

        if (!enabled || (retentionDays <= 0 && maxRows <= 0)) {
            return;
        }
        if (!pruning.compareAndSet(false, true)) {
            return;
        }
        try {
            LocalDateTime cutoffDt = retentionDays > 0 ? LocalDateTime.now().minusDays(retentionDays) : null;
            repository.pruneChunk(cutoffDt, maxRows, ActivityLogRepository.DEFAULT_PRUNE_CHUNK_SIZE);
        } finally {
            pruning.set(false);
        }
    }

    public void flushAndShutdown() {
        CancellableTask.cancelQuietly(flushTask);
        CancellableTask.cancelQuietly(maintenanceTask);
        while (!queue.isEmpty()) {
            List<ActivityLogEntry> drain = new ArrayList<>(ActivityLogRepository.MAX_INSERT_CHUNK_ROWS);
            while (drain.size() < ActivityLogRepository.MAX_INSERT_CHUNK_ROWS) {
                ActivityLogEntry next = queue.poll();
                if (next == null) {
                    break;
                }
                queueSize.decrementAndGet();
                drain.add(next);
            }
            if (!drain.isEmpty()) {
                repository.insertBatch(drain);
            }
        }
    }

    public CompletableFuture<ActivityLogPage> queryLogs(ParsedLogQuery query) {
        return repository.queryLogs(
                query.targetToken(),
                query.targetUuid(),
                query.events(),
                query.page(),
                DEFAULT_PAGE_SIZE
        );
    }

    public static ParsedLogQuery parseLogQuery(String[] args) {
        if (args == null || args.length == 0 || args[0] == null || args[0].isBlank()) {
            throw new IllegalArgumentException("Usage: /mauthadmin log <player|uuid|all> [event1..event5] [page]");
        }

        String targetToken = args[0].trim();
        UUID targetUuid = null;
        if (targetToken.matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")) {
            targetUuid = UUID.fromString(targetToken);
        }

        List<ActivityEventType> events = new ArrayList<>(MAX_EVENTS_FILTER);
        int page = 1;

        for (int i = 1; i < args.length; i++) {
            String raw = args[i];
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String token = raw.trim();
            if (token.toLowerCase(Locale.ROOT).startsWith("page:")) {
                page = parsePositivePage(token.substring(5), token);
                continue;
            }
            if (token.matches("^\\d+$")) {
                page = parsePositivePage(token, token);
                continue;
            }
            Optional<ActivityEventType> parsedEvent = ActivityEventType.fromToken(token);
            if (parsedEvent.isEmpty()) {
                throw new IllegalArgumentException("Unknown event '" + token + "'. Valid events: "
                        + String.join(", ", ActivityEventType.allNames()));
            }
            if (!events.contains(parsedEvent.get())) {
                if (events.size() >= MAX_EVENTS_FILTER) {
                    throw new IllegalArgumentException("You can select up to " + MAX_EVENTS_FILTER + " events per query.");
                }
                events.add(parsedEvent.get());
            }
        }

        return new ParsedLogQuery(targetToken, targetUuid, List.copyOf(events), page);
    }

    private static int parsePositivePage(String digits, String fullToken) {
        try {
            int val = Integer.parseInt(digits.trim());
            if (val < 1) {
                throw new IllegalArgumentException("Page number must be >= 1: " + fullToken);
            }
            return val;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid page number: " + fullToken);
        }
    }

    public static String formatLogLine(ActivityLogEntry entry) {
        String dt = entry.eventDateTime() != null
                ? ActivityLogRepository.DATETIME_FORMATTER.format(entry.eventDateTime())
                : "-";
        String safeUser = ChatUI.escapeMiniMessage(entry.playerName() != null ? entry.playerName() : "SYSTEM");
        String eventTag = colorEventType(entry.eventType());

        StringBuilder sb = new StringBuilder();
        sb.append("  <color:#ffa502>»</color> <dark_gray>[</dark_gray><gray>")
                .append(dt)
                .append("</gray><dark_gray>]</dark_gray> ")
                .append(eventTag)
                .append(" <dark_gray>•</dark_gray> <yellow>")
                .append(safeUser)
                .append("</yellow>");

        if (entry.actorName() != null && !entry.actorName().isBlank()) {
            sb.append(" <dark_gray>• by</dark_gray> <aqua>")
                    .append(ChatUI.escapeMiniMessage(entry.actorName()))
                    .append("</aqua>");
        }
        if (entry.ipAddress() != null && !entry.ipAddress().isBlank()) {
            sb.append(" <dark_gray>•</dark_gray> <white>")
                    .append(ChatUI.escapeMiniMessage(entry.ipAddress()))
                    .append("</white>");
        }
        if (entry.detail() != null && !entry.detail().isBlank()) {
            sb.append(" <dark_gray>•</dark_gray> <gray>")
                    .append(ChatUI.escapeMiniMessage(entry.detail()))
                    .append("</gray>");
        }
        return sb.toString();
    }

    private static String colorEventType(ActivityEventType type) {
        if (type == null) {
            return "<gray>UNKNOWN</gray>";
        }
        String name = type.name();
        if (name.startsWith("ADMIN_")) {
            return "<light_purple><b>" + name + "</b></light_purple>";
        }
        if (name.startsWith("SJB_")) {
            return "<aqua><b>" + name + "</b></aqua>";
        }
        if (type == ActivityEventType.PASSWORD_FAIL_ATTEMPT
                || type == ActivityEventType.LOGIN_LOCKOUT
                || type == ActivityEventType.AUTH_TIMEOUT
                || type == ActivityEventType.OFFICIAL_SPOOF_BLOCKED
                || type == ActivityEventType.TRANSFER_GUARD_KICK
                || type == ActivityEventType.PROXY_GUARD_BLOCK
                || type == ActivityEventType.RESET_CODE_FAIL_ATTEMPT
                || type == ActivityEventType.RESET_CODE_LOCKOUT) {
            return "<red><b>" + name + "</b></red>";
        }
        return "<gold><b>" + name + "</b></gold>";
    }

    private static String sanitizeSingleLine(String raw, int maxLen, String fallback) {
        if (raw == null) {
            return fallback;
        }
        String cleaned = raw.replaceAll("[\\r\\n\\t\\p{Cntrl}]", " ").trim();
        if (cleaned.isEmpty()) {
            return fallback;
        }
        return cleaned.length() > maxLen ? cleaned.substring(0, maxLen) : cleaned;
    }
}

package net.mappleproject.mappleauth.protocol;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.LongSupplier;

/**
 * Thread-safe connection and click-rate limiter for Paper Configuration Phase dialogs.
 * Prevents Slowloris/connection-holding bot attacks and BCrypt submit floods.
 */
public class PendingConfigLimiter {

    public enum AcquireResult {
        ALLOWED,
        PER_IP_LIMIT,
        GLOBAL_LIMIT
    }

    private static final class PendingSlot {
        final String ip;
        long lastSubmitAtMillis;

        PendingSlot(String ip) {
            this.ip = ip;
            this.lastSubmitAtMillis = Long.MIN_VALUE;
        }
    }

    private final int maxGlobal;
    private final int maxPerIp;
    private final long submitCooldownMillis;
    private final LongSupplier clock;

    private final Object lock = new Object();
    private final Map<UUID, PendingSlot> activeConnections = new HashMap<>();
    private final Map<String, Integer> ipCounts = new HashMap<>();

    public PendingConfigLimiter(int maxGlobal, int maxPerIp, long submitCooldownMillis) {
        this(maxGlobal, maxPerIp, submitCooldownMillis, System::currentTimeMillis);
    }

    public PendingConfigLimiter(int maxGlobal, int maxPerIp, long submitCooldownMillis, LongSupplier clock) {
        this.maxGlobal = Math.max(0, maxGlobal);
        this.maxPerIp = Math.max(0, maxPerIp);
        this.submitCooldownMillis = Math.max(0L, submitCooldownMillis);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public AcquireResult tryAcquire(UUID connectionId, String ip) {
        if (connectionId == null) {
            return AcquireResult.GLOBAL_LIMIT;
        }
        String normalizedIp = normalizeIp(ip);
        synchronized (lock) {
            if (activeConnections.containsKey(connectionId)) {
                return AcquireResult.ALLOWED;
            }
            if (maxPerIp > 0 && normalizedIp != null) {
                int currentIpCount = ipCounts.getOrDefault(normalizedIp, 0);
                if (currentIpCount >= maxPerIp) {
                    return AcquireResult.PER_IP_LIMIT;
                }
            }
            if (maxGlobal > 0 && activeConnections.size() >= maxGlobal) {
                return AcquireResult.GLOBAL_LIMIT;
            }
            activeConnections.put(connectionId, new PendingSlot(normalizedIp));
            if (normalizedIp != null) {
                ipCounts.merge(normalizedIp, 1, Integer::sum);
            }
            return AcquireResult.ALLOWED;
        }
    }

    public void release(UUID connectionId) {
        if (connectionId == null) {
            return;
        }
        synchronized (lock) {
            PendingSlot removed = activeConnections.remove(connectionId);
            if (removed != null && removed.ip != null) {
                ipCounts.computeIfPresent(removed.ip, (k, count) -> count <= 1 ? null : count - 1);
            }
        }
    }

    public boolean tryAcquireSubmit(UUID connectionId) {
        if (connectionId == null) {
            return false;
        }
        long now = clock.getAsLong();
        synchronized (lock) {
            PendingSlot slot = activeConnections.get(connectionId);
            if (slot == null) {
                return false;
            }
            if (slot.lastSubmitAtMillis != Long.MIN_VALUE && (now - slot.lastSubmitAtMillis) < submitCooldownMillis) {
                return false;
            }
            slot.lastSubmitAtMillis = now;
            return true;
        }
    }

    public int activeGlobalCount() {
        synchronized (lock) {
            return activeConnections.size();
        }
    }

    public int activeIpCount(String ip) {
        String normalizedIp = normalizeIp(ip);
        if (normalizedIp == null) {
            return 0;
        }
        synchronized (lock) {
            return ipCounts.getOrDefault(normalizedIp, 0);
        }
    }

    private static String normalizeIp(String ip) {
        if (ip == null) {
            return null;
        }
        String trimmed = ip.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}

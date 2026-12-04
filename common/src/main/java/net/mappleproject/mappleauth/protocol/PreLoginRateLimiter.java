package net.mappleproject.mappleauth.protocol;

import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Thread-safe rate limiter for incoming ProtocolLib login packets.
 * Protects Mojang API lookups and database connections against per-IP floods
 * and distributed bot swarms while keeping memory strictly bounded.
 */
public class PreLoginRateLimiter {

    private final int maxPerIpPerWindow;
    private final long perIpWindowMillis;
    private final int maxGlobalPerWindow;
    private final long globalWindowMillis;
    private final int maxTrackedIps;
    private final LongSupplier clock;

    private final Map<String, WindowCounter> ipWindows = new ConcurrentHashMap<>();
    private final WindowCounter globalCounter;
    private final Object evictionLock = new Object();

    public PreLoginRateLimiter(int maxPerIpPerWindow, long perIpWindowMillis,
                               int maxGlobalPerWindow, long globalWindowMillis) {
        this(maxPerIpPerWindow, perIpWindowMillis, maxGlobalPerWindow, globalWindowMillis,
                10_000, System::currentTimeMillis);
    }

    public PreLoginRateLimiter(int maxPerIpPerWindow, long perIpWindowMillis,
                               int maxGlobalPerWindow, long globalWindowMillis,
                               int maxTrackedIps, LongSupplier clock) {
        this.maxPerIpPerWindow = Math.max(0, maxPerIpPerWindow);
        this.perIpWindowMillis = Math.max(1L, perIpWindowMillis);
        this.maxGlobalPerWindow = Math.max(0, maxGlobalPerWindow);
        this.globalWindowMillis = Math.max(1L, globalWindowMillis);
        this.maxTrackedIps = Math.max(16, maxTrackedIps);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.globalCounter = new WindowCounter(this.clock.getAsLong());
    }

    /**
     * Checks whether a login packet from {@code ip} should be allowed right now.
     * Per-IP limits are checked before the global burst cap so a single abusive IP
     * cannot exhaust the global budget for legitimate players.
     */
    public boolean allow(String ip) {
        long now = clock.getAsLong();

        if (maxPerIpPerWindow > 0 && ip != null && !ip.isBlank()) {
            WindowCounter counter = ipWindows.get(ip);
            if (counter == null) {
                evictIfNeeded(now);
                counter = ipWindows.computeIfAbsent(ip, k -> new WindowCounter(now));
            }
            if (!counter.tryAcquire(now, perIpWindowMillis, maxPerIpPerWindow)) {
                return false;
            }
        }

        if (maxGlobalPerWindow > 0) {
            return globalCounter.tryAcquire(now, globalWindowMillis, maxGlobalPerWindow);
        }

        return true;
    }

    public int trackedIpCount() {
        return ipWindows.size();
    }

    private void evictIfNeeded(long now) {
        if (ipWindows.size() < maxTrackedIps) {
            return;
        }
        synchronized (evictionLock) {
            if (ipWindows.size() < maxTrackedIps) {
                return;
            }
            ipWindows.entrySet().removeIf(entry -> entry.getValue().isExpired(now, perIpWindowMillis));
            // If an attack uses unique spoofed IPs faster than windows expire, trim oldest capacity slice
            if (ipWindows.size() >= maxTrackedIps) {
                int toRemove = Math.max(1, maxTrackedIps / 4);
                Iterator<String> it = ipWindows.keySet().iterator();
                while (it.hasNext() && toRemove > 0) {
                    it.next();
                    it.remove();
                    toRemove--;
                }
            }
        }
    }

    private static final class WindowCounter {
        private long windowStart;
        private int count;

        private WindowCounter(long windowStart) {
            this.windowStart = windowStart;
            this.count = 0;
        }

        private synchronized boolean tryAcquire(long now, long windowMillis, int maxCount) {
            if (now - windowStart >= windowMillis) {
                windowStart = now;
                count = 1;
                return true;
            }
            if (count >= maxCount) {
                return false;
            }
            count++;
            return true;
        }

        private synchronized boolean isExpired(long now, long windowMillis) {
            return (now - windowStart) >= windowMillis;
        }
    }
}

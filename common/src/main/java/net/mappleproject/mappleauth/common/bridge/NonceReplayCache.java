package net.mappleproject.mappleauth.common.bridge;

import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Bounded anti-replay cache storing previously seen bridge nonces inside the validity window.
 */
public final class NonceReplayCache {

    private final long ttlMillis;
    private final int maxEntries;
    private final LongSupplier clock;
    private final Map<String, Long> seenNonces = new ConcurrentHashMap<>();
    private final Object evictionLock = new Object();

    public NonceReplayCache() {
        this(60_000L, 20_000, System::currentTimeMillis);
    }

    public NonceReplayCache(long ttlMillis, int maxEntries, LongSupplier clock) {
        this.ttlMillis = Math.max(1_000L, ttlMillis);
        this.maxEntries = Math.max(32, maxEntries);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * Marks {@code nonceKey} as seen if not already present inside its TTL window.
     *
     * @return {@code true} if fresh, {@code false} if replayed.
     */
    public boolean markAndCheckFresh(String nonceKey) {
        if (nonceKey == null || nonceKey.isEmpty()) {
            return false;
        }
        long now = clock.getAsLong();
        if (seenNonces.size() >= maxEntries && !seenNonces.containsKey(nonceKey)) {
            evictIfNeeded(now);
        }

        final boolean[] fresh = {false};
        seenNonces.compute(nonceKey, (key, expiresAt) -> {
            if (expiresAt != null && now < expiresAt) {
                return expiresAt;
            }
            fresh[0] = true;
            return now + ttlMillis;
        });
        return fresh[0];
    }

    private void evictIfNeeded(long now) {
        synchronized (evictionLock) {
            if (seenNonces.size() < maxEntries) {
                return;
            }
            seenNonces.entrySet().removeIf(e -> now >= e.getValue());
            if (seenNonces.size() >= maxEntries) {
                int toRemove = Math.max(1, maxEntries / 4);
                Iterator<String> it = seenNonces.keySet().iterator();
                while (it.hasNext() && toRemove > 0) {
                    it.next();
                    it.remove();
                    toRemove--;
                }
            }
        }
    }
}

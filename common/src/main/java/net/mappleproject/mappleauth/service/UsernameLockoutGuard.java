package net.mappleproject.mappleauth.service;

import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Per-username brute-force guard with configurable failed-attempt threshold (default 5)
 * and progressive lockdown escalation ({@code 15s -> 20s -> 30s -> 1m -> 5m -> 10m} max).
 * Intentionally keys by normalized username rather than IP so shared NAT/localhost players are never cross-blocked.
 */
public class UsernameLockoutGuard {

    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    private static final long[] LOCKDOWN_SECONDS = {15L, 20L, 30L, 60L, 300L, 600L};
    private static final long STATE_IDLE_TTL_MILLIS = 6L * 3600_000L;
    private static final int MAX_ENTRIES = 10_000;

    public record FailureOutcome(
            int attemptsInCycle,
            int maxAttempts,
            boolean triggeredKick,
            long lockDurationSeconds
    ) {}

    private static final class GuardState {
        int attemptsInCycle;
        int offenseLevel;
        long lockedUntilMillis;
        long lastActivityMillis;
    }

    private final LongSupplier clock;
    private final Map<String, GuardState> states = new ConcurrentHashMap<>();

    public UsernameLockoutGuard() {
        this(System::currentTimeMillis);
    }

    public UsernameLockoutGuard(LongSupplier clock) {
        this.clock = clock != null ? clock : System::currentTimeMillis;
    }

    public boolean isLocked(String username) {
        return getRemainingLockoutSeconds(username) > 0L;
    }

    public long getRemainingLockoutSeconds(String username) {
        String key = keyFor(username);
        if (key == null) {
            return 0L;
        }
        long now = clock.getAsLong();
        GuardState state = states.get(key);
        if (state == null) {
            return 0L;
        }
        synchronized (state) {
            if (state.lockedUntilMillis > now) {
                long remainingMillis = state.lockedUntilMillis - now;
                return Math.max(1L, (remainingMillis + 999L) / 1000L);
            }
        }
        return 0L;
    }

    public FailureOutcome recordFailure(String username) {
        return recordFailure(username, DEFAULT_MAX_ATTEMPTS);
    }

    public FailureOutcome recordFailure(String username, int maxAttemptsPerCycle) {
        int threshold = Math.max(1, maxAttemptsPerCycle);
        String key = keyFor(username);
        if (key == null) {
            return new FailureOutcome(1, threshold, false, 0L);
        }

        long now = clock.getAsLong();
        pruneIfNeeded(now);

        GuardState state = states.computeIfAbsent(key, k -> new GuardState());
        synchronized (state) {
            if ((now - state.lastActivityMillis) > STATE_IDLE_TTL_MILLIS) {
                state.attemptsInCycle = 0;
                state.offenseLevel = 0;
                state.lockedUntilMillis = 0L;
            }
            state.lastActivityMillis = now;
            state.attemptsInCycle++;
            boolean triggered = state.attemptsInCycle >= threshold;
            long durationSec = 0L;
            if (triggered) {
                state.attemptsInCycle = 0;
                state.offenseLevel++;
                int idx = Math.min(state.offenseLevel - 1, LOCKDOWN_SECONDS.length - 1);
                durationSec = LOCKDOWN_SECONDS[idx];
                state.lockedUntilMillis = now + (durationSec * 1000L);
            }
            return new FailureOutcome(
                    triggered ? threshold : state.attemptsInCycle,
                    threshold,
                    triggered,
                    durationSec
            );
        }
    }

    public void clearSuccess(String username) {
        String key = keyFor(username);
        if (key != null) {
            states.remove(key);
        }
    }

    public void pruneExpired() {
        long now = clock.getAsLong();
        states.entrySet().removeIf(entry -> {
            GuardState state = entry.getValue();
            synchronized (state) {
                return state.lockedUntilMillis <= now && (now - state.lastActivityMillis) > STATE_IDLE_TTL_MILLIS;
            }
        });
    }

    private void pruneIfNeeded(long now) {
        if (states.size() < MAX_ENTRIES) {
            return;
        }
        pruneExpired();
        int toDrop = Math.max(1, MAX_ENTRIES / 4);
        Iterator<String> it = states.keySet().iterator();
        while (it.hasNext() && toDrop > 0) {
            it.next();
            it.remove();
            toDrop--;
        }
    }

    private static String keyFor(String username) {
        if (username == null) {
            return null;
        }
        String normalized = username.trim().toLowerCase(Locale.ROOT);
        return normalized.isEmpty() ? null : "n:" + normalized;
    }
}

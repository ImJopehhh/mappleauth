package net.mappleproject.mappleauth.service;

import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Brute-force guard for {@code /resetpassword} with a 5-attempt kick threshold and
 * progressive lockdown escalation ({@code 1m -> 2m -> 3m -> 5m -> 10m} max).
 */
public class ResetCodeGuard {

    public static final int MAX_ATTEMPTS_PER_CYCLE = 5;
    private static final long[] LOCKDOWN_SECONDS = {60L, 120L, 180L, 300L, 600L};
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

    public ResetCodeGuard() {
        this(System::currentTimeMillis);
    }

    public ResetCodeGuard(LongSupplier clock) {
        this.clock = clock != null ? clock : System::currentTimeMillis;
    }

    public boolean isLocked(UUID uuid, String ip) {
        return getRemainingLockoutSeconds(uuid, ip) > 0L;
    }

    public long getRemainingLockoutSeconds(UUID uuid, String ip) {
        long now = clock.getAsLong();
        long maxRemainingMillis = 0L;
        for (String key : keysFor(uuid, ip)) {
            if (key == null) {
                continue;
            }
            GuardState state = states.get(key);
            if (state != null) {
                synchronized (state) {
                    if (state.lockedUntilMillis > now) {
                        maxRemainingMillis = Math.max(maxRemainingMillis, state.lockedUntilMillis - now);
                    }
                }
            }
        }
        return maxRemainingMillis > 0L ? Math.max(1L, (maxRemainingMillis + 999L) / 1000L) : 0L;
    }

    public FailureOutcome recordFailure(UUID uuid, String ip) {
        long now = clock.getAsLong();
        pruneIfNeeded(now);

        FailureOutcome primaryOutcome = null;
        for (String key : keysFor(uuid, ip)) {
            if (key == null) {
                continue;
            }
            GuardState state = states.computeIfAbsent(key, k -> new GuardState());
            synchronized (state) {
                if ((now - state.lastActivityMillis) > STATE_IDLE_TTL_MILLIS) {
                    state.attemptsInCycle = 0;
                    state.offenseLevel = 0;
                    state.lockedUntilMillis = 0L;
                }
                state.lastActivityMillis = now;
                state.attemptsInCycle++;
                boolean triggered = state.attemptsInCycle >= MAX_ATTEMPTS_PER_CYCLE;
                long durationSec = 0L;
                if (triggered) {
                    state.attemptsInCycle = 0;
                    state.offenseLevel++;
                    int idx = Math.min(state.offenseLevel - 1, LOCKDOWN_SECONDS.length - 1);
                    durationSec = LOCKDOWN_SECONDS[idx];
                    state.lockedUntilMillis = now + (durationSec * 1000L);
                }
                FailureOutcome candidate = new FailureOutcome(
                        triggered ? MAX_ATTEMPTS_PER_CYCLE : state.attemptsInCycle,
                        MAX_ATTEMPTS_PER_CYCLE,
                        triggered,
                        durationSec
                );
                if (primaryOutcome == null
                        || (candidate.triggeredKick() && !primaryOutcome.triggeredKick())
                        || candidate.lockDurationSeconds() > primaryOutcome.lockDurationSeconds()
                        || candidate.attemptsInCycle() > primaryOutcome.attemptsInCycle()) {
                    primaryOutcome = candidate;
                }
            }
        }
        return primaryOutcome != null
                ? primaryOutcome
                : new FailureOutcome(1, MAX_ATTEMPTS_PER_CYCLE, false, 0L);
    }

    public void clearSuccess(UUID uuid, String ip) {
        for (String key : keysFor(uuid, ip)) {
            if (key != null) {
                states.remove(key);
            }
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

    private static String[] keysFor(UUID uuid, String ip) {
        String uuidKey = uuid != null ? "u:" + uuid : null;
        String ipKey = (ip != null && !ip.isBlank()) ? "i:" + ip.trim() : null;
        return new String[]{uuidKey, ipKey};
    }
}

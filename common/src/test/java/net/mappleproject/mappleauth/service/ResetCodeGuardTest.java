package net.mappleproject.mappleauth.service;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ResetCodeGuardTest {

    @Test
    void enforcesFiveAttemptThresholdAndProgressiveLockdownEscalation() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        ResetCodeGuard guard = new ResetCodeGuard(clock::get);
        UUID uuid = UUID.randomUUID();
        String ip = "203.0.113.20";

        // Cycle 1: 5 failures -> 1m (60s) lockdown
        for (int i = 1; i <= 4; i++) {
            var res = guard.recordFailure(uuid, ip);
            assertFalse(res.triggeredKick());
            assertEquals(i, res.attemptsInCycle());
        }
        var lock1 = guard.recordFailure(uuid, ip);
        assertTrue(lock1.triggeredKick());
        assertEquals(60L, lock1.lockDurationSeconds());
        assertTrue(guard.isLocked(uuid, ip));

        // Advance 61s -> expires; Cycle 2: 5 failures -> 2m (120s) lockdown
        clock.addAndGet(61_000L);
        assertFalse(guard.isLocked(uuid, ip));
        for (int i = 1; i <= 4; i++) {
            assertFalse(guard.recordFailure(uuid, ip).triggeredKick());
        }
        var lock2 = guard.recordFailure(uuid, ip);
        assertTrue(lock2.triggeredKick());
        assertEquals(120L, lock2.lockDurationSeconds());

        // Cycle 3 -> 3m (180s)
        clock.addAndGet(121_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(uuid, ip);
        assertEquals(180L, guard.recordFailure(uuid, ip).lockDurationSeconds());

        // Cycle 4 -> 5m (300s)
        clock.addAndGet(181_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(uuid, ip);
        assertEquals(300L, guard.recordFailure(uuid, ip).lockDurationSeconds());

        // Cycle 5 -> max 10m (600s)
        clock.addAndGet(301_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(uuid, ip);
        assertEquals(600L, guard.recordFailure(uuid, ip).lockDurationSeconds());

        // Cycle 6 -> still capped at max 10m (600s)
        clock.addAndGet(601_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(uuid, ip);
        assertEquals(600L, guard.recordFailure(uuid, ip).lockDurationSeconds());
    }

    @Test
    void clearsStateOnSuccessfulReset() {
        AtomicLong clock = new AtomicLong(5_000_000L);
        ResetCodeGuard guard = new ResetCodeGuard(clock::get);
        UUID uuid = UUID.randomUUID();
        String ip = "198.51.100.7";

        for (int i = 0; i < 4; i++) {
            guard.recordFailure(uuid, ip);
        }
        guard.clearSuccess(uuid, ip);

        var next = guard.recordFailure(uuid, ip);
        assertFalse(next.triggeredKick());
        assertEquals(1, next.attemptsInCycle());
    }
}

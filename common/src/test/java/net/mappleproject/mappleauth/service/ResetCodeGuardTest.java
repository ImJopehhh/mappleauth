package net.mappleproject.mappleauth.service;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ResetCodeGuardTest {

    @Test
    void enforcesFiveAttemptThresholdAndProgressiveLockdownEscalation() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        ResetCodeGuard guard = new ResetCodeGuard(clock::get);
        String username = "MYVICE";

        // Cycle 1: 5 failures -> 15s lockdown
        for (int i = 1; i <= 4; i++) {
            var res = guard.recordFailure(username);
            assertFalse(res.triggeredKick());
            assertEquals(i, res.attemptsInCycle());
        }
        var lock1 = guard.recordFailure(username);
        assertTrue(lock1.triggeredKick());
        assertEquals(15L, lock1.lockDurationSeconds());
        assertTrue(guard.isLocked(username));

        // Cycle 2 -> 20s
        clock.addAndGet(16_000L);
        assertFalse(guard.isLocked(username));
        for (int i = 1; i <= 4; i++) {
            assertFalse(guard.recordFailure(username).triggeredKick());
        }
        var lock2 = guard.recordFailure(username);
        assertTrue(lock2.triggeredKick());
        assertEquals(20L, lock2.lockDurationSeconds());

        // Cycle 3 -> 30s
        clock.addAndGet(21_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(username);
        assertEquals(30L, guard.recordFailure(username).lockDurationSeconds());

        // Cycle 4 -> 1m (60s)
        clock.addAndGet(31_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(username);
        assertEquals(60L, guard.recordFailure(username).lockDurationSeconds());

        // Cycle 5 -> 5m (300s)
        clock.addAndGet(61_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(username);
        assertEquals(300L, guard.recordFailure(username).lockDurationSeconds());

        // Cycle 6 -> max 10m (600s)
        clock.addAndGet(301_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(username);
        assertEquals(600L, guard.recordFailure(username).lockDurationSeconds());

        // Cycle 7 -> capped at max 10m (600s)
        clock.addAndGet(601_000L);
        for (int i = 1; i <= 4; i++) guard.recordFailure(username);
        assertEquals(600L, guard.recordFailure(username).lockDurationSeconds());
    }

    @Test
    void locksByCaseInsensitiveUsernameOnlyAndDoesNotAffectOtherUsernames() {
        AtomicLong clock = new AtomicLong(2_000_000L);
        ResetCodeGuard guard = new ResetCodeGuard(clock::get);

        for (int i = 0; i < 5; i++) {
            guard.recordFailure("MYVICE");
        }
        assertTrue(guard.isLocked("myvice"));
        assertTrue(guard.isLocked("MYVICE"));
        assertFalse(guard.isLocked("Joselyz"));
        assertFalse(guard.isLocked("OtherCrack"));
    }

    @Test
    void clearsStateAndEscalationOnSuccess() {
        AtomicLong clock = new AtomicLong(5_000_000L);
        UsernameLockoutGuard guard = new UsernameLockoutGuard(clock::get);

        for (int i = 0; i < 5; i++) {
            guard.recordFailure("MYVICE", 5);
        }
        assertTrue(guard.isLocked("MYVICE"));
        clock.addAndGet(16_000L);
        guard.clearSuccess("myvice");

        var next = guard.recordFailure("MYVICE", 5);
        assertFalse(next.triggeredKick());
        assertEquals(1, next.attemptsInCycle());

        for (int i = 2; i <= 4; i++) guard.recordFailure("MYVICE", 5);
        assertEquals(15L, guard.recordFailure("MYVICE", 5).lockDurationSeconds(),
                "Escalation must reset to 15s after clearSuccess");
    }
}

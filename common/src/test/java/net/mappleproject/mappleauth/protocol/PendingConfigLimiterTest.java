package net.mappleproject.mappleauth.protocol;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class PendingConfigLimiterTest {

    @Test
    void enforcesGlobalAndPerIpCapsAndSupportsIdempotentRelease() {
        PendingConfigLimiter limiter = new PendingConfigLimiter(3, 2, 1000L, System::currentTimeMillis);

        UUID c1 = UUID.randomUUID();
        UUID c2 = UUID.randomUUID();
        UUID c3 = UUID.randomUUID();
        UUID c4 = UUID.randomUUID();

        // Same IP up to 2 allowed, 3rd blocked by per-IP cap
        assertEquals(PendingConfigLimiter.AcquireResult.ALLOWED, limiter.tryAcquire(c1, "203.0.113.10"));
        assertEquals(PendingConfigLimiter.AcquireResult.ALLOWED, limiter.tryAcquire(c2, "203.0.113.10"));
        assertEquals(PendingConfigLimiter.AcquireResult.PER_IP_LIMIT, limiter.tryAcquire(c3, "203.0.113.10"));

        // Different IP fills remaining global slot (3rd global), 4th blocked by global cap
        assertEquals(PendingConfigLimiter.AcquireResult.ALLOWED, limiter.tryAcquire(c3, "203.0.113.11"));
        assertEquals(PendingConfigLimiter.AcquireResult.GLOBAL_LIMIT, limiter.tryAcquire(c4, "203.0.113.12"));
        assertEquals(3, limiter.activeGlobalCount());

        // Release c1 twice -> idempotent, only frees 1 slot
        limiter.release(c1);
        limiter.release(c1);
        assertEquals(2, limiter.activeGlobalCount());
        assertEquals(1, limiter.activeIpCount("203.0.113.10"));

        // Now another connection on first IP succeeds
        assertEquals(PendingConfigLimiter.AcquireResult.ALLOWED, limiter.tryAcquire(c4, "203.0.113.10"));
    }

    @Test
    void enforcesSubmitCooldownPerConnection() {
        AtomicLong clock = new AtomicLong(10_000L);
        PendingConfigLimiter limiter = new PendingConfigLimiter(60, 2, 1000L, clock::get);
        UUID conn = UUID.randomUUID();

        assertEquals(PendingConfigLimiter.AcquireResult.ALLOWED, limiter.tryAcquire(conn, "127.0.0.1"));
        assertTrue(limiter.tryAcquireSubmit(conn));
        assertFalse(limiter.tryAcquireSubmit(conn), "Immediate second click must be rejected by submit cooldown");

        clock.addAndGet(999L);
        assertFalse(limiter.tryAcquireSubmit(conn));

        clock.addAndGet(1L);
        assertTrue(limiter.tryAcquireSubmit(conn), "Click after 1000ms cooldown must succeed");

        limiter.release(conn);
        assertFalse(limiter.tryAcquireSubmit(conn), "Released connection cannot submit");
    }
}

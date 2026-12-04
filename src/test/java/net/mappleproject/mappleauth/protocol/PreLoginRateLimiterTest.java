package net.mappleproject.mappleauth.protocol;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class PreLoginRateLimiterTest {

    @Test
    void enforcesPerIpWindowAndRecoversAfterWindowExpires() {
        AtomicLong clock = new AtomicLong(1_000L);
        PreLoginRateLimiter limiter = new PreLoginRateLimiter(3, 10_000L, 100, 1_000L, 1_000, clock::get);

        assertTrue(limiter.allow("203.0.113.10"));
        assertTrue(limiter.allow("203.0.113.10"));
        assertTrue(limiter.allow("203.0.113.10"));
        assertFalse(limiter.allow("203.0.113.10"), "4th connection inside window must be throttled");

        // Different IP is unaffected when global cap is not hit
        assertTrue(limiter.allow("203.0.113.11"));

        clock.addAndGet(10_001L);
        assertTrue(limiter.allow("203.0.113.10"), "Window reset must permit reconnecting");
    }

    @Test
    void enforcesGlobalBurstCapAgainstDistributedBotAttack() {
        AtomicLong clock = new AtomicLong(5_000L);
        PreLoginRateLimiter limiter = new PreLoginRateLimiter(5, 10_000L, 2, 1_000L, 1_000, clock::get);

        assertTrue(limiter.allow("198.51.100.1"));
        assertTrue(limiter.allow("198.51.100.2"));
        assertFalse(limiter.allow("198.51.100.3"), "Global burst cap must block distributed bot flood");

        clock.addAndGet(1_001L);
        assertTrue(limiter.allow("198.51.100.3"));
    }

    @Test
    void capsTrackedIpMapSizeDuringSpoofedFlood() {
        AtomicLong clock = new AtomicLong(20_000L);
        PreLoginRateLimiter limiter = new PreLoginRateLimiter(5, 60_000L, 1_000, 1_000L, 16, clock::get);

        for (int i = 0; i < 64; i++) {
            assertTrue(limiter.allow("192.0.2." + i));
        }

        assertTrue(limiter.trackedIpCount() <= 16,
                "Tracked IP map must remain bounded, got: " + limiter.trackedIpCount());
    }

    @Test
    void isolatesLoginLocksByIpAndUsername() {
        String attackerLock = ProtocolLibAuthListener.buildLockKey("198.51.100.99", "Steve");
        String victimLock = ProtocolLibAuthListener.buildLockKey("203.0.113.5", "steve");

        assertNotEquals(attackerLock, victimLock);
        assertEquals(
                ProtocolLibAuthListener.buildLockKey("203.0.113.5", "Steve"),
                victimLock
        );
    }
}

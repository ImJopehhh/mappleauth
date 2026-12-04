package net.mappleproject.mappleauth.mojang;

import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class MojangCircuitBreakerTest {

    @Test
    void opensAfterThresholdFailuresAndHalfOpensAfterCooldown() {
        AtomicLong clock = new AtomicLong(10_000L);
        MojangService.CircuitBreaker breaker = new MojangService.CircuitBreaker(3, 30_000L, clock::get);

        assertFalse(breaker.isOpen());
        breaker.recordFailure();
        breaker.recordFailure();
        assertFalse(breaker.isOpen());

        breaker.recordFailure();
        assertTrue(breaker.isOpen(), "Circuit must open after consecutive failures reach threshold");

        clock.addAndGet(29_999L);
        assertTrue(breaker.isOpen());

        clock.addAndGet(2L);
        assertFalse(breaker.isOpen(), "Circuit must close after cooldown expires");

        breaker.recordFailure();
        breaker.recordSuccess();
        breaker.recordFailure();
        assertFalse(breaker.isOpen(), "Success must reset consecutive failure counter");
    }

    @Test
    void lookupResultDistinguishesOfficialNotFoundAndUnavailable() {
        UUID uuid = UUID.randomUUID();
        var official = MojangService.MojangLookupResult.official(uuid);
        assertEquals(MojangService.LookupStatus.OFFICIAL, official.status());
        assertEquals(uuid, official.uuid());

        var notFound = MojangService.MojangLookupResult.notFound();
        assertEquals(MojangService.LookupStatus.NOT_FOUND, notFound.status());
        assertNull(notFound.uuid());

        var unavailable = MojangService.MojangLookupResult.unavailable();
        assertEquals(MojangService.LookupStatus.UNAVAILABLE, unavailable.status());
        assertNull(unavailable.uuid());
    }

    @Test
    void rejectsMalformedOrInjectionUsernamesBeforeRemoteLookup() {
        assertTrue(MojangService.isValidLookupUsername("Notch_123"));
        assertFalse(MojangService.isValidLookupUsername(null));
        assertFalse(MojangService.isValidLookupUsername(""));
        assertFalse(MojangService.isValidLookupUsername("../admin"));
        assertFalse(MojangService.isValidLookupUsername("Steve?foo=bar"));
        assertFalse(MojangService.isValidLookupUsername("ThisNameIsWayTooLong17"));
    }
}

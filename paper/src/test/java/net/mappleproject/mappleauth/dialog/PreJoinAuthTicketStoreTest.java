package net.mappleproject.mappleauth.dialog;

import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinAuthTicketStoreTest {

    @Test
    void consumesValidTicketOnceMatchingIpAndExpiresAfterTtl() {
        AtomicLong clock = new AtomicLong(50_000L);
        PreJoinAuthTicketStore store = new PreJoinAuthTicketStore(30_000L, clock::get);

        UUID uuid = UUID.randomUUID();
        store.issue(uuid, "198.51.100.5", PreJoinAuthTicketStore.AuthAction.REGISTER);

        // Wrong IP must NOT consume or clear valid ticket for attacker IP
        assertTrue(store.consume(uuid, "192.0.2.99").isEmpty());

        Optional<PreJoinAuthTicketStore.AuthAction> action = store.consume(uuid, "198.51.100.5");
        assertTrue(action.isPresent());
        assertEquals(PreJoinAuthTicketStore.AuthAction.REGISTER, action.get());

        // Single-use: second consume must be empty
        assertTrue(store.consume(uuid, "198.51.100.5").isEmpty());

        // Expired ticket must not succeed
        store.issue(uuid, "198.51.100.5", PreJoinAuthTicketStore.AuthAction.LOGIN);
        clock.addAndGet(30_001L);
        assertTrue(store.consume(uuid, "198.51.100.5").isEmpty());
    }
}

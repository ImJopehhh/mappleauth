package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.SyncToken;
import net.mappleproject.mappleauth.service.BedrockSyncService.PendingSjbSession;
import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

public class BedrockSyncTest {

    @Test
    public void testSyncTokenExpiration() {
        Timestamp now = new Timestamp(System.currentTimeMillis());
        Timestamp past = new Timestamp(System.currentTimeMillis() - 1000);
        SyncToken expired = new SyncToken("123456", "2535400000000000", "BedrockUser", "JavaUser", now, past);
        assertTrue(expired.isExpired(), "Token with past timestamp must be expired");

        Timestamp future = new Timestamp(System.currentTimeMillis() + 600_000);
        SyncToken valid = new SyncToken("654321", "2535400000000000", "BedrockUser", "JavaUser", now, future);
        assertFalse(valid.isExpired(), "Token with future timestamp must not be expired");
    }

    @Test
    public void testPendingSjbSessionExpiration() {
        UUID javaUuid = UUID.randomUUID();
        UUID bedrockUuid = UUID.randomUUID();
        PendingSjbSession freshSession = new PendingSjbSession(javaUuid, "2535400000000000", "JavaUser", "BedrockUser", bedrockUuid, System.currentTimeMillis());
        assertFalse(freshSession.isExpired(), "Fresh session must not be expired");

        PendingSjbSession oldSession = new PendingSjbSession(javaUuid, "2535400000000000", "JavaUser", "BedrockUser", bedrockUuid, System.currentTimeMillis() - 40_000L);
        assertTrue(oldSession.isExpired(), "Session older than 30s must be expired");
    }

    @Test
    public void testBedrockLinkRecord() {
        UUID uuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());
        BedrockLink link = new BedrockLink("2535411122233344", "GamertagSteve", uuid, "Steve", now);

        assertEquals("2535411122233344", link.bedrockXuid());
        assertEquals("GamertagSteve", link.bedrockName());
        assertEquals(uuid, link.javaUuid());
        assertEquals("Steve", link.javaUsername());
        assertEquals(now, link.linkedAt());
    }

    @Test
    public void testPendingSjbSessionIdentitySeparation() {
        UUID javaUuid = UUID.randomUUID();
        UUID bedrockUuid = UUID.randomUUID();
        PendingSjbSession session = new PendingSjbSession(javaUuid, "2535400000000000", "Joselyz", "reknah8402", bedrockUuid, System.currentTimeMillis());

        assertEquals("Joselyz", session.javaUsername());
        assertEquals("reknah8402", session.bedrockUsername());
        assertNotEquals(session.javaUsername(), session.bedrockUsername());
    }
}

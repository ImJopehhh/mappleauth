package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.database.AltRepository.AltRecord;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.service.AltDetectionService.AltAccountEntry;
import net.mappleproject.mappleauth.service.AltDetectionService.AltReport;
import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

public class AltDetectionTest {

    @Test
    public void testAltRecordCreation() {
        UUID uuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());
        AltRecord record = new AltRecord(
                uuid,
                "TestPlayer",
                AccountType.OFFICIAL,
                true,
                null,
                "127.0.0.1",
                now
        );

        assertEquals(uuid, record.uuid());
        assertEquals("TestPlayer", record.username());
        assertEquals(AccountType.OFFICIAL, record.accountType());
        assertTrue(record.isOfficialLocked());
        assertNull(record.bedrockXuid());
        assertEquals("127.0.0.1", record.matchedIp());
        assertEquals(now, record.lastSeen());
    }

    @Test
    public void testAltAccountEntrySjbDetection() {
        UUID bedrockAltUuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());

        AltAccountEntry regularAlt = new AltAccountEntry(
                UUID.randomUUID(),
                "CrackedAlt",
                AccountType.CRACK,
                false,
                null,
                "10.0.0.1",
                now,
                false,
                false
        );
        assertFalse(regularAlt.isSjbPair());
        assertFalse(regularAlt.isOnline());

        AltAccountEntry sjbAlt = new AltAccountEntry(
                bedrockAltUuid,
                "reknah8402",
                AccountType.BEDROCK,
                false,
                "2535443958017630",
                "10.0.0.1",
                now,
                true,
                true
        );
        assertTrue(sjbAlt.isSjbPair(), "SJB linked Bedrock identity must be identified as isSjbPair = true");
        assertTrue(sjbAlt.isOnline());
    }

    @Test
    public void testAltReportCounts() {
        UUID targetUuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());

        List<AltAccountEntry> entries = new ArrayList<>();
        entries.add(new AltAccountEntry(UUID.randomUUID(), "Alt1", AccountType.CRACK, false, null, "192.168.1.10", now, true, false));
        entries.add(new AltAccountEntry(UUID.randomUUID(), "Alt2", AccountType.CRACK, false, null, "192.168.1.10", now, false, false));
        entries.add(new AltAccountEntry(UUID.randomUUID(), "BedrockSjb", AccountType.BEDROCK, false, "253540000", "192.168.1.10", now, true, true));

        AltReport report = new AltReport(targetUuid, "MainPlayer", "192.168.1.10", entries);

        assertEquals(targetUuid, report.targetUuid());
        assertEquals("MainPlayer", report.targetUsername());
        assertEquals("192.168.1.10", report.currentIp());
        assertEquals(3, report.alts().size());

        long onlineCount = report.alts().stream().filter(AltAccountEntry::isOnline).count();
        assertEquals(2, onlineCount);

        long sjbCount = report.alts().stream().filter(AltAccountEntry::isSjbPair).count();
        assertEquals(1, sjbCount);

        long suspiciousCount = report.alts().stream().filter(a -> !a.isSjbPair()).count();
        assertEquals(2, suspiciousCount);
    }

    @Test
    public void testExemptionCacheMatching() {
        UUID whitelistedUuid = UUID.randomUUID();
        UUID otherUuid = UUID.randomUUID();
        Set<String> exemptSet = Set.of(
                whitelistedUuid.toString().toLowerCase(),
                "trustedplayer",
                "192.168.10.5",
                "2001:db8::1"
        );

        assertTrue(AltDetectionService.matchesExemption(exemptSet, whitelistedUuid, "Random", "1.1.1.1"));
        assertTrue(AltDetectionService.matchesExemption(exemptSet, otherUuid, "TrustedPlayer", "1.1.1.1"));
        assertTrue(AltDetectionService.matchesExemption(exemptSet, otherUuid, "Random", " 192.168.10.5 "));
        assertTrue(AltDetectionService.matchesExemption(exemptSet, otherUuid, "Random", "2001:DB8::1"));

        assertFalse(AltDetectionService.matchesExemption(exemptSet, otherUuid, "Stranger", "8.8.8.8"));
        assertFalse(AltDetectionService.matchesExemption(Set.of(), whitelistedUuid, "TrustedPlayer", "192.168.10.5"));
        assertFalse(AltDetectionService.matchesExemption(null, whitelistedUuid, "TrustedPlayer", "192.168.10.5"));
    }
}

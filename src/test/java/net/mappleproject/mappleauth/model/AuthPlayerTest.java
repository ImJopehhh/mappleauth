package net.mappleproject.mappleauth.model;

import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthPlayerTest {

    @Test
    void testOfficialAccount() {
        AuthPlayer officialPlayer = new AuthPlayer(
            UUID.randomUUID(),
            "OfficialUser",
            AccountType.OFFICIAL,
            null,
            true,
            null,
            null,
            new Timestamp(System.currentTimeMillis()),
            new Timestamp(System.currentTimeMillis()),
            "127.0.0.1"
        );

        assertTrue(officialPlayer.isOfficial());
        assertTrue(officialPlayer.isOfficialLocked());
        assertTrue(officialPlayer.isRegistered());
        assertFalse(officialPlayer.isBedrock());
    }

    @Test
    void testBedrockAccount() {
        AuthPlayer bedrockPlayer = new AuthPlayer(
            UUID.randomUUID(),
            ".BedrockUser",
            AccountType.BEDROCK,
            null,
            false,
            "2535412345678901",
            null,
            new Timestamp(System.currentTimeMillis()),
            new Timestamp(System.currentTimeMillis()),
            "127.0.0.1"
        );

        assertTrue(bedrockPlayer.isBedrock());
        assertFalse(bedrockPlayer.isOfficial());
        assertTrue(bedrockPlayer.isRegistered());
        assertEquals("2535412345678901", bedrockPlayer.getBedrockXuid());
    }

    @Test
    void testCrackedAccountAndSession() {
        String testIp = "192.168.1.100";
        long threeHoursLater = System.currentTimeMillis() + (3 * 3600 * 1000L);
        Timestamp activeExpiry = new Timestamp(threeHoursLater);

        AuthPlayer crackedPlayer = new AuthPlayer(
            UUID.randomUUID(),
            "CrackedUser",
            AccountType.CRACK,
            "$2a$10$e8O6vLd.hashedpassword",
            false,
            null,
            activeExpiry,
            new Timestamp(System.currentTimeMillis()),
            new Timestamp(System.currentTimeMillis()),
            testIp
        );

        assertFalse(crackedPlayer.isOfficial());
        assertFalse(crackedPlayer.isBedrock());
        assertTrue(crackedPlayer.isRegistered());

        // Same IP with active session -> valid
        assertTrue(crackedPlayer.isSessionActive(testIp));

        // Different IP -> invalid (must re-enter password)
        assertFalse(crackedPlayer.isSessionActive("192.168.1.200"));

        // Expired session -> invalid
        crackedPlayer.setSessionExpiry(new Timestamp(System.currentTimeMillis() - 1000L));
        assertFalse(crackedPlayer.isSessionActive(testIp));
    }

    @Test
    void testOfficialAccountEnforcesLockEvenIfFalse() {
        AuthPlayer legacyOfficialPlayer = new AuthPlayer(
            UUID.randomUUID(),
            "LegacyOfficialUser",
            AccountType.OFFICIAL,
            null,
            false, // legacy boolean false
            null,
            null,
            new Timestamp(System.currentTimeMillis()),
            new Timestamp(System.currentTimeMillis()),
            "127.0.0.1"
        );

        assertTrue(legacyOfficialPlayer.isOfficial());
        assertTrue(legacyOfficialPlayer.isOfficialLocked(), "Official account must always be locked even if flag was initialized false");
    }
}

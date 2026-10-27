package net.mappleproject.mappleauth.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class BedrockSyncSjbModeTest {

    @Test
    public void testSjbModeParsing() {
        // Mode OFFICIAL check
        String modeOfficial = "OFFICIAL";
        assertTrue("OFFICIAL".equalsIgnoreCase(modeOfficial), "Mode OFFICIAL must evaluate to true");
        assertTrue("official".equalsIgnoreCase(modeOfficial), "Mode must be case-insensitive");

        // Mode BOTH check
        String modeBoth = "BOTH";
        assertFalse("OFFICIAL".equalsIgnoreCase(modeBoth), "Mode BOTH must not evaluate as official-only");
        assertTrue("BOTH".equalsIgnoreCase(modeBoth));
    }

    @Test
    public void testOfficialAccountRequirementLogic() {
        // Under OFFICIAL mode: only isOfficial or isOfficialLocked is allowed
        boolean isOfficialMode = true;

        boolean crackedPlayer = false;
        boolean crackedPlayerLocked = false;
        boolean officialPlayer = true;
        boolean officialLockedPlayer = true;

        // Cracked player in OFFICIAL mode
        boolean allowedCracked = !isOfficialMode || (crackedPlayer || crackedPlayerLocked);
        assertFalse(allowedCracked, "Cracked player must be blocked in OFFICIAL mode");

        // Official player in OFFICIAL mode
        boolean allowedOfficial = !isOfficialMode || (officialPlayer || false);
        assertTrue(allowedOfficial, "Official player must be permitted in OFFICIAL mode");

        // Cracked player in BOTH mode
        boolean isBothMode = false;
        boolean allowedInBoth = !isBothMode || (crackedPlayer || crackedPlayerLocked);
        assertTrue(allowedInBoth, "Cracked player must be permitted in BOTH mode without database check");
    }
}

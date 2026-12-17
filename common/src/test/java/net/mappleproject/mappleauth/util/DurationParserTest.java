package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DurationParserTest {

    @Test
    void parsesSingleCompoundAndSpacedDurationsWithinLimit() {
        assertEquals(1800L, DurationParser.parseResetExpirySeconds(null));
        assertEquals(1800L, DurationParser.parseResetExpirySeconds("   "));
        assertEquals(45L, DurationParser.parseResetExpirySeconds("45s"));
        assertEquals(960L, DurationParser.parseResetExpirySeconds("16m"));
        assertEquals(3600L, DurationParser.parseResetExpirySeconds("1h"));
        assertEquals(9000L, DurationParser.parseResetExpirySeconds("2h30m"));
        assertEquals(9000L, DurationParser.parseResetExpirySeconds("2h 30m"));
        assertEquals(4530L, DurationParser.parseResetExpirySeconds("1h15m30s"));
        assertEquals(21600L, DurationParser.parseResetExpirySeconds("6h"));
    }

    @Test
    void rejectsOutOfRangeAndInvalidDurations() {
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("0s"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("5s"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("-10m"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("6h1s"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("7h"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("1d"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("abc"));
        assertThrows(IllegalArgumentException.class, () -> DurationParser.parseResetExpirySeconds("1h1h"));
    }

    @Test
    void formatsHumanReadableDurationsCorrectly() {
        assertEquals("45 seconds", DurationParser.formatDuration(45));
        assertEquals("16 minutes", DurationParser.formatDuration(960));
        assertEquals("2 hours 30 minutes", DurationParser.formatDuration(9000));
        assertEquals("1 hour 1 minute 1 second", DurationParser.formatDuration(3661));
        assertEquals("6 hours", DurationParser.formatDuration(21600));
    }

    @Test
    void exposesExpectedResetExpirySuggestions() {
        assertTrue(DurationParser.RESET_EXPIRY_SUGGESTIONS.containsAll(
                java.util.List.of("30s", "10m", "15m", "30m", "40m", "1h", "3h", "6h")));
    }
}

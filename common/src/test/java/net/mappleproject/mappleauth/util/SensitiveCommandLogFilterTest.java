package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SensitiveCommandLogFilterTest {

    @Test
    void suppressesPasswordBearingAuthCommandsAcrossPlatforms() {
        // Paper format
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /l arjuna123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /login secretPass"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /register pass123 pass123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /reg pass123 pass123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /changepassword old new"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /changepw old new"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /mappleauth:l arjuna123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /mauth login arjuna123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("Admin issued server command: /mauthadmin setpassword MYVICE newpass"));

        // Velocity & Bungee formats
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE -> executed command /login secret123"));
        assertTrue(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE executed command: /register pass1 pass1"));
    }

    @Test
    void doesNotSuppressNonPasswordCommandsOrNormalLogs() {
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /gamemode creative"));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /mauth profile"));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE issued server command: /mauth help"));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage("Admin issued server command: /mauthadmin stats"));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage("MYVICE joined the game"));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage(null));
        assertFalse(SensitiveCommandLogFilter.shouldSuppressLogMessage(""));
    }
}

package net.mappleproject.mappleauth.compat;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ServerCompatibilityCheckerTest {

    @Test
    void acceptsPaperPurpurAndFoliaWithRequiredApisAndJava21Plus() {
        assertTrue(ServerCompatibilityChecker.isJavaSupported(21));
        assertTrue(ServerCompatibilityChecker.isJavaSupported(25));
        assertFalse(ServerCompatibilityChecker.isJavaSupported(17));

        assertTrue(ServerCompatibilityChecker.isServerCompatible(true, true));
        assertFalse(ServerCompatibilityChecker.isServerCompatible(false, true), "Older Paper/Spigot lacking Dialog API must be rejected");
        assertFalse(ServerCompatibilityChecker.isServerCompatible(true, false), "Server lacking Paper scheduler API must be rejected");
    }

    @Test
    void detectsPlatformNamesAccurately() {
        assertEquals("Folia", ServerCompatibilityChecker.detectPlatform(true, "Paper"));
        assertEquals("Purpur", ServerCompatibilityChecker.detectPlatform(false, "Purpur"));
        assertEquals("Paper", ServerCompatibilityChecker.detectPlatform(false, "Paper"));
        assertEquals("Spigot", ServerCompatibilityChecker.detectPlatform(false, "Spigot"));
    }
}

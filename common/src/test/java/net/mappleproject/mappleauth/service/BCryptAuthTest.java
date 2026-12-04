package net.mappleproject.mappleauth.service;

import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;

import static org.junit.jupiter.api.Assertions.*;

class BCryptAuthTest {

    @Test
    void testBCryptHashingAndVerification() {
        String password = "SecretPassword123!";
        String salt = BCrypt.gensalt(10);
        String hash = BCrypt.hashpw(password, salt);

        assertNotNull(hash);
        assertTrue(hash.startsWith("$2a$10$"));

        // Match
        assertTrue(BCrypt.checkpw(password, hash));

        // Mismatch
        assertFalse(BCrypt.checkpw("WrongPassword", hash));
    }
}

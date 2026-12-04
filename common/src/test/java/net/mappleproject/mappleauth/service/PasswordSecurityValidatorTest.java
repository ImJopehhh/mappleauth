package net.mappleproject.mappleauth.service;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class PasswordSecurityValidatorTest {

    private static final List<String> BLOCKED = List.of(
            "123456", "qwerty", "abcdef", "password", "password123"
    );

    @Test
    void rejectsTooShortOrTooLongPasswords() {
        assertTrue(PasswordSecurityValidator.validate("12345", "Steve", true, BLOCKED).isPresent());
        assertTrue(PasswordSecurityValidator.validate("a".repeat(33), "Steve", true, BLOCKED).isPresent());
    }

    @Test
    void rejectsCommonBlockedPasswordsCaseInsensitively() {
        Optional<String> numErr = PasswordSecurityValidator.validate("123456", "Steve", true, BLOCKED);
        Optional<String> upperErr = PasswordSecurityValidator.validate("QWERTY", "Steve", true, BLOCKED);
        Optional<String> alphaErr = PasswordSecurityValidator.validate("AbCdEf", "Steve", true, BLOCKED);

        assertTrue(numErr.isPresent());
        assertTrue(upperErr.isPresent());
        assertTrue(alphaErr.isPresent());
    }

    @Test
    void rejectsRepeatedSingleCharacterPasswords() {
        assertTrue(PasswordSecurityValidator.validate("111111", "Steve", true, BLOCKED).isPresent());
        assertTrue(PasswordSecurityValidator.validate("aaaaaa", "Steve", true, BLOCKED).isPresent());
    }

    @Test
    void rejectsUsernameAsPasswordWhenEnabled() {
        assertTrue(PasswordSecurityValidator.validate("Steve", "steve", true, BLOCKED).isPresent());
        assertTrue(PasswordSecurityValidator.validate("steve123", "steve123", true, BLOCKED).isPresent());
        assertTrue(PasswordSecurityValidator.validate("steve99", "steve99", false, BLOCKED).isEmpty());
    }

    @Test
    void allowsStrongAndExcludedPasswords() {
        assertTrue(PasswordSecurityValidator.validate("Mapple#2026!", "Steve", true, BLOCKED).isEmpty());
        assertTrue(PasswordSecurityValidator.validate("mapple", "Steve", true, BLOCKED).isEmpty());
        assertTrue(PasswordSecurityValidator.validate("mapplemc", "Steve", true, BLOCKED).isEmpty());
    }
}

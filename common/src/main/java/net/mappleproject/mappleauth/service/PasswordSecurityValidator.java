package net.mappleproject.mappleauth.service;

import java.util.Collection;
import java.util.Locale;
import java.util.Optional;

/**
 * Validates password strength for registration and password changes.
 * Never applied during login so existing accounts can still sign in and update weak passwords.
 */
public final class PasswordSecurityValidator {

    public static final int MIN_LENGTH = 6;
    public static final int MAX_LENGTH = 32;

    private PasswordSecurityValidator() {
    }

    public static Optional<String> validate(
            String password,
            String username,
            boolean blockUsernameAsPassword,
            Collection<String> blockedPasswords
    ) {
        if (password == null || password.length() < MIN_LENGTH || password.length() > MAX_LENGTH) {
            return Optional.of("Password length must be between " + MIN_LENGTH + " and " + MAX_LENGTH + " characters!");
        }

        if (isAllSameCharacter(password)) {
            return Optional.of("Password cannot consist of a single repeated character!");
        }

        if (blockUsernameAsPassword && username != null && !username.isBlank()
                && password.equalsIgnoreCase(username.trim())) {
            return Optional.of("Password cannot be the same as your username!");
        }

        if (blockedPasswords != null && !blockedPasswords.isEmpty()) {
            String normalized = password.trim().toLowerCase(Locale.ROOT);
            for (String blocked : blockedPasswords) {
                if (blocked != null && !blocked.isBlank()
                        && normalized.equals(blocked.trim().toLowerCase(Locale.ROOT))) {
                    return Optional.of("That password is too common or weak. Please choose a stronger password!");
                }
            }
        }

        return Optional.empty();
    }

    private static boolean isAllSameCharacter(String value) {
        if (value.isEmpty()) {
            return false;
        }
        char first = value.charAt(0);
        for (int i = 1; i < value.length(); i++) {
            if (value.charAt(i) != first) {
                return false;
            }
        }
        return true;
    }
}

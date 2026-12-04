package net.mappleproject.mappleauth.database;

public final class DatabaseConfigValidator {

    public record ValidationResult(boolean valid, boolean unconfigured, String reason) {
        public static ValidationResult ok() {
            return new ValidationResult(true, false, "");
        }

        public static ValidationResult unconfigured(String reason) {
            return new ValidationResult(false, true, reason);
        }

        public static ValidationResult invalid(String reason) {
            return new ValidationResult(false, false, reason);
        }
    }

    private DatabaseConfigValidator() {}

    public static ValidationResult validateMySql(String host, int port, String database, String username, String password) {
        if (isBlank(host) || isBlank(database) || isBlank(username)) {
            return ValidationResult.unconfigured("MySQL host, database, or username is empty.");
        }
        if (port < 1 || port > 65535) {
            return ValidationResult.invalid("MySQL port must be between 1 and 65535.");
        }
        return ValidationResult.ok();
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }
}

package net.mappleproject.mappleauth.model;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Categorized activity log event types recorded for administrative auditing.
 */
public enum ActivityEventType {
    // Core Auth & Account
    REGISTER,
    TOS_ACCEPT,
    LOGIN,
    LOGOUT,
    PASSWORD_FAIL_ATTEMPT,
    PASSWORD_CHANGE,

    // Security & Guard
    LOGIN_LOCKOUT,
    AUTH_TIMEOUT,
    OFFICIAL_SPOOF_BLOCKED,
    TRANSFER_GUARD_KICK,
    PROXY_GUARD_BLOCK,
    RESET_PASSWORD,
    RESET_CODE_FAIL_ATTEMPT,
    RESET_CODE_LOCKOUT,

    // SJB Synchronization & SJB Auth Lifecycle
    SJB_LINK,
    SJB_UNLINK,
    SJB_AUTO_UNSYNC,
    SJB_LOGIN,
    SJB_LOGOUT,
    SJB_PASSWORD_FAIL_ATTEMPT,
    SJB_PASSWORD_CHANGE,
    SJB_LOGIN_LOCKOUT,
    SJB_AUTH_TIMEOUT,
    SJB_SESSION_TAKEOVER,

    // Admin Actions
    ADMIN_PASSWORD_SET,
    ADMIN_PASSWORD_CODE,
    ADMIN_UNREGISTER,
    ADMIN_LOCK,
    ADMIN_UNLOCK,
    ADMIN_FORCELINK,
    ADMIN_UNLINK,
    ADMIN_EXEMPT_ADD,
    ADMIN_EXEMPT_REMOVE,
    ADMIN_RELOAD;

    public static Optional<ActivityEventType> fromToken(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        if ("ADMIN_SETPASSWORD".equals(normalized)) {
            return Optional.of(ADMIN_PASSWORD_SET);
        }
        for (ActivityEventType value : values()) {
            if (value.name().equals(normalized)) {
                return Optional.of(value);
            }
        }
        return Optional.empty();
    }

    public static List<String> allNames() {
        return Arrays.stream(values()).map(Enum::name).toList();
    }
}

package net.mappleproject.mappleauth.common.platform;

import java.util.UUID;

/**
 * Hooks platform-specific limbo, sound, alt tracking, and post-auth routing into shared {@code AuthService}.
 */
public interface AuthSessionGateway {

    boolean isUnauthenticated(UUID uuid);

    boolean isIpLocked(String ip);

    long getRemainingLockoutSeconds(String ip);

    int recordFailedAttempt(PlatformPlayer player, String ip);

    void onAuthSuccess(PlatformPlayer player, String ip, boolean registration);

    void onLogout(PlatformPlayer player);

    void onPasswordChanged(PlatformPlayer player);

    default boolean isSjbSession(UUID uuid) {
        return false;
    }
}

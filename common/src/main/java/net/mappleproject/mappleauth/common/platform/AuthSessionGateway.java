package net.mappleproject.mappleauth.common.platform;

import net.mappleproject.mappleauth.service.UsernameLockoutGuard;

import java.util.UUID;

/**
 * Hooks platform-specific limbo, sound, alt tracking, and post-auth routing into shared {@code AuthService}.
 */
public interface AuthSessionGateway {

    boolean isUnauthenticated(UUID uuid);

    boolean isUsernameLocked(String username);

    long getRemainingLockoutSeconds(String username);

    UsernameLockoutGuard.FailureOutcome recordFailedAttempt(PlatformPlayer player, String ip);

    void clearFailedAttempts(String username);

    void onAuthSuccess(PlatformPlayer player, String ip, boolean registration);

    void onLogout(PlatformPlayer player);

    void onPasswordChanged(PlatformPlayer player);

    default boolean isSjbSession(UUID uuid) {
        return false;
    }
}

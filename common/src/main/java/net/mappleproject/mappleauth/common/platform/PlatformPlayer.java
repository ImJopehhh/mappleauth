package net.mappleproject.mappleauth.common.platform;

import java.util.UUID;

/**
 * Platform-independent representation of a connected player across Paper, Velocity, and BungeeCord.
 */
public interface PlatformPlayer extends PlatformCommandSender {

    UUID getUniqueId();

    String getIp();

    boolean isOnline();

    void kickMiniMessage(String miniMessage);

    default void showTitleMiniMessage(String title, String subtitle, int fadeInMillis, int stayMillis, int fadeOutMillis) {
    }

    default void sendActionBarMiniMessage(String miniMessage) {
    }

    default void clearTitle() {
    }
}

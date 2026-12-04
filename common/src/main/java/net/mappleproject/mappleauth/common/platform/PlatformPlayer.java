package net.mappleproject.mappleauth.common.platform;

import java.util.UUID;

/**
 * Platform-independent representation of a connected player across Paper, Velocity, and BungeeCord.
 */
public interface PlatformPlayer {

    UUID getUniqueId();

    String getName();

    String getIp();

    boolean isOnline();

    boolean hasPermission(String permission);

    void sendMiniMessage(String miniMessage);

    void kickMiniMessage(String miniMessage);
}

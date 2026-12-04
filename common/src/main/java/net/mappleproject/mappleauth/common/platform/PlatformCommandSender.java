package net.mappleproject.mappleauth.common.platform;

/**
 * Platform-neutral command sender supporting console and players across Paper, Velocity, and BungeeCord.
 */
public interface PlatformCommandSender {

    String getName();

    boolean hasPermission(String permission);

    void sendMiniMessage(String miniMessage);
}

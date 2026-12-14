package net.mappleproject.mappleauth.protocol;

import org.bukkit.entity.Player;

import java.net.InetSocketAddress;

/**
 * Neutral contract for pre-login protocol session, rate-lock tracking, and optional Limbo packet hooks.
 * <p>
 * Intentionally avoids any {@code com.comphenix.protocol.*} imports so core plugin
 * classes can load safely when ProtocolLib is not installed (e.g. Proxy-Bridge mode
 * or graceful standalone startup failure).
 */
public interface ProtocolAuthHook {

    LoginSession getSession(InetSocketAddress address);

    void removeSession(InetSocketAddress address);

    void releaseLoginLock(String ip, String username);

    default void hideClientInventory(Player player) {
    }

    void shutdown();
}

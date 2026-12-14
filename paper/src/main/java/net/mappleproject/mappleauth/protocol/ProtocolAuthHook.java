package net.mappleproject.mappleauth.protocol;

import java.net.InetSocketAddress;

/**
 * Neutral contract for pre-login protocol session and rate-lock tracking.
 * <p>
 * Intentionally avoids any {@code com.comphenix.protocol.*} imports so core plugin
 * classes can load safely when ProtocolLib is not installed (e.g. Proxy-Bridge mode
 * or graceful standalone startup failure).
 */
public interface ProtocolAuthHook {

    LoginSession getSession(InetSocketAddress address);

    void removeSession(InetSocketAddress address);

    void releaseLoginLock(String ip, String username);

    void shutdown();
}

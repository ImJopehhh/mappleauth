package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.ProtocolLibrary;
import com.comphenix.protocol.ProtocolManager;
import net.mappleproject.mappleauth.MappleAuth;

import java.net.InetSocketAddress;

/**
 * Isolated helper that references ProtocolLib classes only after
 * {@code MappleAuth.onEnable()} has verified ProtocolLib is enabled.
 */
public final class ProtocolLibRegistrar {

    private ProtocolLibRegistrar() {
    }

    public static ProtocolAuthHook register(MappleAuth plugin) {
        ProtocolManager manager = ProtocolLibrary.getProtocolManager();
        ProtocolLibAuthListener authListener = new ProtocolLibAuthListener(plugin);
        manager.getAsynchronousManager()
                .registerAsyncHandler(authListener)
                .start();

        TabHeadPacketListener tabHeadListener = new TabHeadPacketListener(plugin);
        manager.addPacketListener(tabHeadListener);

        return new ProtocolAuthHook() {
            @Override
            public LoginSession getSession(InetSocketAddress address) {
                return authListener.getSession(address);
            }

            @Override
            public void removeSession(InetSocketAddress address) {
                authListener.removeSession(address);
            }

            @Override
            public void releaseLoginLock(String ip, String username) {
                authListener.releaseLoginLock(ip, username);
            }

            @Override
            public void shutdown() {
                try {
                    manager.removePacketListener(tabHeadListener);
                } catch (Throwable ignored) {
                }
                authListener.shutdown();
            }
        };
    }
}

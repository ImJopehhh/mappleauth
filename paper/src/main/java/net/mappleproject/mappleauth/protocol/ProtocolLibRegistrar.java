package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.ProtocolLibrary;
import com.comphenix.protocol.ProtocolManager;
import net.mappleproject.mappleauth.MappleAuth;
import org.bukkit.entity.Player;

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

        LimboInventoryPacketListener limboPacketListener = new LimboInventoryPacketListener(plugin);
        manager.addPacketListener(limboPacketListener);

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
            public void hideClientInventory(Player player) {
                limboPacketListener.sendEmptyInventory(player);
            }

            @Override
            public void shutdown() {
                try {
                    manager.removePacketListener(tabHeadListener);
                } catch (Throwable ignored) {
                }
                try {
                    manager.removePacketListener(limboPacketListener);
                } catch (Throwable ignored) {
                }
                authListener.shutdown();
            }
        };
    }

    /**
     * Registers only the Play-phase Limbo packet guard & inventory-hiding hook
     * for Paper Proxy-Bridge backends when ProtocolLib is installed.
     */
    public static ProtocolAuthHook registerBridgeLimboHook(MappleAuth plugin) {
        ProtocolManager manager = ProtocolLibrary.getProtocolManager();
        LimboInventoryPacketListener limboPacketListener = new LimboInventoryPacketListener(plugin);
        manager.addPacketListener(limboPacketListener);

        return new ProtocolAuthHook() {
            @Override
            public LoginSession getSession(InetSocketAddress address) {
                return null;
            }

            @Override
            public void removeSession(InetSocketAddress address) {
            }

            @Override
            public void releaseLoginLock(String ip, String username) {
            }

            @Override
            public void hideClientInventory(Player player) {
                limboPacketListener.sendEmptyInventory(player);
            }

            @Override
            public void shutdown() {
                try {
                    manager.removePacketListener(limboPacketListener);
                } catch (Throwable ignored) {
                }
            }
        };
    }
}

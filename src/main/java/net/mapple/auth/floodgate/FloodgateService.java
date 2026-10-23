package net.mapple.auth.floodgate;

import net.mapple.auth.MappleAuth;
import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;
import org.geysermc.floodgate.api.FloodgateApi;
import org.geysermc.floodgate.api.handshake.HandshakeHandler;
import org.geysermc.floodgate.api.handshake.HandshakeHandlers;
import org.geysermc.floodgate.api.player.FloodgatePlayer;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class FloodgateService {

    private final MappleAuth plugin;
    private final boolean floodgateInstalled;
    private final Set<InetSocketAddress> bedrockAddresses = ConcurrentHashMap.newKeySet();

    public FloodgateService(MappleAuth plugin) {
        this.plugin = plugin;
        this.floodgateInstalled = Bukkit.getPluginManager().isPluginEnabled("floodgate");
        if (floodgateInstalled) {
            plugin.getLogger().info("[MappleAuth] Floodgate detected! Bedrock auto-login & SJB enabled.");
            registerHandshakeTracker();
        } else {
            plugin.getLogger().info("[MappleAuth] Floodgate not found. Running in Java-only mode.");
        }
    }

    private void registerHandshakeTracker() {
        try {
            Plugin fgPlugin = Bukkit.getPluginManager().getPlugin("floodgate");
            if (fgPlugin != null) {
                Field injectorField = fgPlugin.getClass().getDeclaredField("injector");
                injectorField.setAccessible(true);
                Object injector = injectorField.get(fgPlugin);
                if (injector != null) {
                    Method getInstanceMethod = injector.getClass().getMethod("getInstance", Class.class);
                    HandshakeHandlers handlers = (HandshakeHandlers) getInstanceMethod.invoke(injector, HandshakeHandlers.class);
                    if (handlers != null) {
                        handlers.addHandshakeHandler(data -> {
                            if (data.isFloodgatePlayer() && data.getChannel() != null) {
                                SocketAddress remote = data.getChannel().remoteAddress();
                                if (remote instanceof InetSocketAddress inet) {
                                    bedrockAddresses.add(inet);
                                }
                            }
                        });
                        plugin.getLogger().info("[MappleAuth] Registered Floodgate HandshakeHandler for real-time Bedrock connection tracking.");
                    }
                }
            }
        } catch (Throwable t) {
            plugin.getLogger().warning("[MappleAuth] Notice: HandshakeHandler hook bypassed (" + t.getMessage() + "), using Netty pipeline & UUID detection.");
        }
    }

    public boolean isFloodgateInstalled() {
        return floodgateInstalled;
    }

    public boolean isBedrockAddress(InetSocketAddress address) {
        return address != null && bedrockAddresses.contains(address);
    }

    public void removeBedrockAddress(InetSocketAddress address) {
        if (address != null) {
            bedrockAddresses.remove(address);
        }
    }

    public boolean isBedrockPlayer(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return false;
        }
        try {
            return FloodgateApi.getInstance().isFloodgatePlayer(uuid);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public boolean isFloodgateId(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return false;
        }
        try {
            return FloodgateApi.getInstance().isFloodgateId(uuid);
        } catch (Throwable ignored) {
            return uuid.getMostSignificantBits() == 9L;
        }
    }

    public String getPlayerPrefix() {
        if (!floodgateInstalled) {
            return plugin.getConfig().getString("settings.bedrock.prefix", ".");
        }
        try {
            String p = FloodgateApi.getInstance().getPlayerPrefix();
            return p != null ? p : plugin.getConfig().getString("settings.bedrock.prefix", ".");
        } catch (Throwable ignored) {
            return plugin.getConfig().getString("settings.bedrock.prefix", ".");
        }
    }

    public boolean isBedrockUsername(String username) {
        if (username == null || username.isEmpty()) {
            return false;
        }
        String prefix = getPlayerPrefix();
        return username.startsWith(prefix);
    }

    public String getBedrockXuid(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return null;
        }
        try {
            FloodgatePlayer player = FloodgateApi.getInstance().getPlayer(uuid);
            return player != null ? player.getXuid() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    public String getBedrockUsername(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return null;
        }
        try {
            FloodgatePlayer player = FloodgateApi.getInstance().getPlayer(uuid);
            return player != null ? player.getUsername() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }
}

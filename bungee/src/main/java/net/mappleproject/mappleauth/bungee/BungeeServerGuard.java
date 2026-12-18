package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.proxy.ProxyRoutingPolicy;
import net.mappleproject.mappleauth.common.proxy.ProxySessionManager;
import net.mappleproject.mappleauth.util.ChatUI;
import net.md_5.bungee.api.ProxyServer;
import net.md_5.bungee.api.config.ServerInfo;
import net.md_5.bungee.api.connection.ProxiedPlayer;
import net.md_5.bungee.api.connection.Server;
import net.md_5.bungee.api.event.ChatEvent;
import net.md_5.bungee.api.event.PlayerDisconnectEvent;
import net.md_5.bungee.api.event.PluginMessageEvent;
import net.md_5.bungee.api.event.ServerConnectEvent;
import net.md_5.bungee.api.event.ServerConnectedEvent;
import net.md_5.bungee.api.event.ServerKickEvent;
import net.md_5.bungee.api.plugin.Listener;
import net.md_5.bungee.event.EventHandler;
import net.md_5.bungee.event.EventPriority;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.Optional;
import java.util.UUID;

public class BungeeServerGuard implements Listener {

    private final BungeePlatformAdapter platform;
    private final ProxyServer proxy;
    private final ProxySessionManager sessionManager;

    public BungeeServerGuard(
            BungeePlatformAdapter platform,
            ProxyServer proxy,
            ProxySessionManager sessionManager
    ) {
        this.platform = platform;
        this.proxy = proxy;
        this.sessionManager = sessionManager;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onServerConnect(ServerConnectEvent event) {
        ProxiedPlayer player = event.getPlayer();
        if (!sessionManager.isUnauthenticated(player.getUniqueId())) {
            return;
        }

        String targetName = event.getTarget() != null ? event.getTarget().getName() : null;
        if (ProxyRoutingPolicy.canConnectToServer(true, targetName, sessionManager.getAuthServers())) {
            return;
        }

        Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                sessionManager.getAuthServers(),
                name -> proxy.getServerInfo(name) != null,
                null
        );
        if (fallbackName.isPresent()) {
            ServerInfo fallbackInfo = proxy.getServerInfo(fallbackName.get());
            if (fallbackInfo != null) {
                if (player.getServer() != null) {
                    boolean kicked = sessionManager.recordUnauthorizedTransfer(
                            platform.wrapPlayer(player), targetName, fallbackName.get()
                    );
                    if (kicked) {
                        event.setCancelled(true);
                        return;
                    }
                    String currentName = player.getServer().getInfo().getName();
                    if (currentName.equalsIgnoreCase(fallbackName.get())) {
                        event.setCancelled(true);
                    } else {
                        event.setTarget(fallbackInfo);
                    }
                    ChatUI.sendError(platform.wrapPlayer(player), "Please complete authentication before switching servers!");
                } else {
                    event.setTarget(fallbackInfo);
                    platform.debug("Routing", "Redirected unauthenticated " + player.getName() + " from " + targetName + " -> " + fallbackName.get());
                }
                return;
            }
        }

        event.setCancelled(true);
        player.disconnect(BungeeMiniMessage.toComponents(sessionManager.getServiceUnavailableMessage()));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onServerKick(ServerKickEvent event) {
        ProxiedPlayer player = event.getPlayer();
        if (!sessionManager.isUnauthenticated(player.getUniqueId())) {
            return;
        }

        String failedServer = event.getKickedFrom() != null ? event.getKickedFrom().getName() : null;
        Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                sessionManager.getAuthServers(),
                name -> proxy.getServerInfo(name) != null,
                failedServer
        );
        if (fallbackName.isPresent()) {
            ServerInfo fallbackInfo = proxy.getServerInfo(fallbackName.get());
            if (fallbackInfo != null) {
                event.setCancelled(true);
                event.setCancelServer(fallbackInfo);
                platform.debug("Routing", "Failover unauthenticated " + player.getName() + " from " + failedServer + " -> " + fallbackName.get());
                return;
            }
        }

        // Fail-closed: never allow kick-redirect to escape to an unauthenticated gameplay server
        event.setCancelled(false);
        event.setCancelServer(null);
        if (event.getReason() == null) {
            event.setReason(BungeeMiniMessage.toSingleComponent(sessionManager.getServiceUnavailableMessage()));
        }
    }

    @EventHandler(priority = EventPriority.NORMAL)
    public void onServerConnected(ServerConnectedEvent event) {
        ProxiedPlayer player = event.getPlayer();
        if (sessionManager.isUnauthenticated(player.getUniqueId())) {
            String currentName = event.getServer() != null && event.getServer().getInfo() != null
                    ? event.getServer().getInfo().getName() : null;
            if (currentName != null && !ProxyRoutingPolicy.isAuthServer(currentName, sessionManager.getAuthServers())) {
                Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                        sessionManager.getAuthServers(),
                        name -> proxy.getServerInfo(name) != null,
                        currentName
                );
                if (fallbackName.isPresent()) {
                    ServerInfo fallbackInfo = proxy.getServerInfo(fallbackName.get());
                    if (fallbackInfo != null) {
                        boolean kicked = sessionManager.recordUnauthorizedTransfer(
                                platform.wrapPlayer(player), currentName, fallbackName.get()
                        );
                        if (!kicked) {
                            player.connect(fallbackInfo);
                            ChatUI.sendError(platform.wrapPlayer(player), "Please complete authentication before switching servers!");
                        }
                        return;
                    }
                }
                player.disconnect(BungeeMiniMessage.toComponents(sessionManager.getServiceUnavailableMessage()));
                return;
            }
        }
        sessionManager.onServerPostConnect(platform.wrapPlayer(player));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(ChatEvent event) {
        if (!(event.getSender() instanceof ProxiedPlayer player)) {
            return;
        }
        if (!sessionManager.isUnauthenticated(player.getUniqueId())) {
            return;
        }
        if (!event.isCommand()) {
            event.setCancelled(true);
            ChatUI.sendError(platform.wrapPlayer(player), "You must log in before you can chat!");
            return;
        }
        if (!sessionManager.isAllowedLimboCommand(event.getMessage())) {
            event.setCancelled(true);
            ChatUI.sendError(platform.wrapPlayer(player), "You must log in before using this command!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPluginMessage(PluginMessageEvent event) {
        if (!BridgeConstants.CHANNEL.equals(event.getTag())) {
            return;
        }
        // Always prevent raw bridge traffic from crossing client <-> backend boundaries.
        event.setCancelled(true);

        if (event.getSender() instanceof ProxiedPlayer clientPlayer) {
            platform.getLogger().warning("[Bridge Security] Dropped spoofed client-originated mappleauth:bridge packet from "
                    + clientPlayer.getName() + " (" + clientPlayer.getUniqueId() + ").");
            return;
        }

        if (event.getSender() instanceof Server server && event.getReceiver() instanceof ProxiedPlayer carrier) {
            String sourceServer = server.getInfo() != null ? server.getInfo().getName() : null;
            sessionManager.handleBackendBridgeMessage(
                    carrier.getUniqueId(),
                    sourceServer,
                    event.getData(),
                    reply -> server.sendData(BridgeConstants.CHANNEL, reply)
            );
        }
    }

    @EventHandler(priority = EventPriority.NORMAL)
    public void onPlayerDisconnect(PlayerDisconnectEvent event) {
        ProxiedPlayer player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        ProxiedPlayer active = proxy.getPlayer(uuid);
        if (active != null && active != player && active.isConnected()) {
            return;
        }
        SocketAddress addr = player.getSocketAddress();
        String ip = (addr instanceof InetSocketAddress inet && inet.getAddress() != null)
                ? inet.getAddress().getHostAddress() : "";
        sessionManager.handleDisconnect(uuid, ip, player.getName());
    }
}

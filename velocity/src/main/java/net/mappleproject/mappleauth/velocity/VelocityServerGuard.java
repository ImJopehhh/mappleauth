package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PluginMessageEvent;
import com.velocitypowered.api.event.player.KickedFromServerEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.ServerPostConnectEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.common.bridge.BridgeConstants;
import net.mappleproject.mappleauth.common.proxy.ProxyRoutingPolicy;
import net.mappleproject.mappleauth.common.proxy.ProxySessionManager;
import net.mappleproject.mappleauth.util.ChatUI;

import java.net.InetSocketAddress;
import java.util.Optional;
import java.util.UUID;

public class VelocityServerGuard {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    public static final MinecraftChannelIdentifier BRIDGE_CHANNEL =
            MinecraftChannelIdentifier.from(BridgeConstants.CHANNEL);

    private final VelocityPlatformAdapter platform;
    private final ProxyServer proxy;
    private final ProxySessionManager sessionManager;

    public VelocityServerGuard(
            VelocityPlatformAdapter platform,
            ProxyServer proxy,
            ProxySessionManager sessionManager
    ) {
        this.platform = platform;
        this.proxy = proxy;
        this.sessionManager = sessionManager;
    }

    @Subscribe(order = PostOrder.LAST)
    public void onServerPreConnect(ServerPreConnectEvent event) {
        Player player = event.getPlayer();
        if (!sessionManager.isUnauthenticated(player.getUniqueId())) {
            return;
        }

        RegisteredServer target = event.getResult().getServer().orElse(event.getOriginalServer());
        String targetName = target != null ? target.getServerInfo().getName() : null;
        if (ProxyRoutingPolicy.canConnectToServer(true, targetName, sessionManager.getAuthServers())) {
            return;
        }

        Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                sessionManager.getAuthServers(),
                name -> proxy.getServer(name).isPresent(),
                null
        );
        if (fallbackName.isPresent()) {
            RegisteredServer fallbackServer = proxy.getServer(fallbackName.get()).orElse(null);
            if (fallbackServer != null) {
                if (event.getPreviousServer() != null) {
                    boolean kicked = sessionManager.recordUnauthorizedTransfer(
                            platform.wrapPlayer(player), targetName, fallbackName.get()
                    );
                    if (kicked) {
                        event.setResult(ServerPreConnectEvent.ServerResult.denied());
                        return;
                    }
                    String prevName = event.getPreviousServer().getServerInfo().getName();
                    if (prevName.equalsIgnoreCase(fallbackName.get())) {
                        event.setResult(ServerPreConnectEvent.ServerResult.denied());
                    } else {
                        event.setResult(ServerPreConnectEvent.ServerResult.allowed(fallbackServer));
                    }
                    ChatUI.sendError(platform.wrapPlayer(player), "Please complete authentication before switching servers!");
                } else {
                    event.setResult(ServerPreConnectEvent.ServerResult.allowed(fallbackServer));
                    platform.debug("Routing", "Redirected unauthenticated " + player.getUsername() + " from " + targetName + " -> " + fallbackName.get());
                }
                return;
            }
        }

        event.setResult(ServerPreConnectEvent.ServerResult.denied());
        player.disconnect(MM.deserialize(sessionManager.getServiceUnavailableMessage()));
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onKickedFromServer(KickedFromServerEvent event) {
        Player player = event.getPlayer();
        if (!sessionManager.isUnauthenticated(player.getUniqueId())) {
            return;
        }

        String failedServer = event.getServer().getServerInfo().getName();
        Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                sessionManager.getAuthServers(),
                name -> proxy.getServer(name).isPresent(),
                failedServer
        );
        if (fallbackName.isPresent()) {
            RegisteredServer fallbackServer = proxy.getServer(fallbackName.get()).orElse(null);
            if (fallbackServer != null) {
                event.setResult(KickedFromServerEvent.RedirectPlayer.create(fallbackServer));
                platform.debug("Routing", "Failover unauthenticated " + player.getUsername() + " from " + failedServer + " -> " + fallbackName.get());
                return;
            }
        }

        Component reason = event.getServerKickReason()
                .orElse(MM.deserialize(sessionManager.getServiceUnavailableMessage()));
        event.setResult(KickedFromServerEvent.DisconnectPlayer.create(reason));
    }

    @Subscribe(order = PostOrder.NORMAL)
    public void onServerPostConnect(ServerPostConnectEvent event) {
        Player player = event.getPlayer();
        if (sessionManager.isUnauthenticated(player.getUniqueId())) {
            String currentName = player.getCurrentServer()
                    .map(conn -> conn.getServerInfo().getName())
                    .orElse(null);
            if (currentName != null && !ProxyRoutingPolicy.isAuthServer(currentName, sessionManager.getAuthServers())) {
                Optional<String> fallbackName = ProxyRoutingPolicy.selectFallbackAuthServer(
                        sessionManager.getAuthServers(),
                        name -> proxy.getServer(name).isPresent(),
                        currentName
                );
                if (fallbackName.isPresent()) {
                    RegisteredServer fallbackServer = proxy.getServer(fallbackName.get()).orElse(null);
                    if (fallbackServer != null) {
                        boolean kicked = sessionManager.recordUnauthorizedTransfer(
                                platform.wrapPlayer(player), currentName, fallbackName.get()
                        );
                        if (!kicked) {
                            player.createConnectionRequest(fallbackServer).fireAndForget();
                            ChatUI.sendError(platform.wrapPlayer(player), "Please complete authentication before switching servers!");
                        }
                        return;
                    }
                }
                player.disconnect(MM.deserialize(sessionManager.getServiceUnavailableMessage()));
                return;
            }
        }
        sessionManager.onServerPostConnect(platform.wrapPlayer(player));
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onPlayerChat(PlayerChatEvent event) {
        Player player = event.getPlayer();
        if (sessionManager.isUnauthenticated(player.getUniqueId())) {
            event.setResult(PlayerChatEvent.ChatResult.denied());
            ChatUI.sendError(platform.wrapPlayer(player), "You must log in before you can chat!");
        }
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onCommandExecute(CommandExecuteEvent event) {
        if (!(event.getCommandSource() instanceof Player player)) {
            return;
        }
        if (sessionManager.isUnauthenticated(player.getUniqueId())
                && !sessionManager.isAllowedLimboCommand(event.getCommand())) {
            event.setResult(CommandExecuteEvent.CommandResult.denied());
            ChatUI.sendError(platform.wrapPlayer(player), "You must log in before using this command!");
        }
    }

    @Subscribe(order = PostOrder.FIRST)
    public void onPluginMessage(PluginMessageEvent event) {
        if (!BRIDGE_CHANNEL.getId().equals(event.getIdentifier().getId())) {
            return;
        }
        // Never allow raw bridge frames to traverse between client and backend.
        event.setResult(PluginMessageEvent.ForwardResult.handled());

        if (event.getSource() instanceof Player clientPlayer) {
            platform.getLogger().warning("[Bridge Security] Dropped spoofed client-originated mappleauth:bridge packet from "
                    + clientPlayer.getUsername() + " (" + clientPlayer.getUniqueId() + ").");
            return;
        }

        if (event.getSource() instanceof ServerConnection serverConn) {
            String sourceServer = serverConn.getServerInfo().getName();
            sessionManager.handleBackendBridgeMessage(
                    serverConn.getPlayer().getUniqueId(),
                    sourceServer,
                    event.getData(),
                    reply -> serverConn.sendPluginMessage(BRIDGE_CHANNEL, reply)
            );
        }
    }

    @Subscribe(order = PostOrder.NORMAL)
    public void onDisconnect(DisconnectEvent event) {
        if (event.getLoginStatus() == DisconnectEvent.LoginStatus.CONFLICTING_LOGIN) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        Optional<Player> active = proxy.getPlayer(uuid);
        if (active.isPresent() && active.get() != player && active.get().isActive()) {
            return;
        }
        InetSocketAddress addr = player.getRemoteAddress();
        String ip = (addr != null && addr.getAddress() != null) ? addr.getAddress().getHostAddress() : "";
        sessionManager.handleDisconnect(uuid, ip, player.getUsername());
    }
}

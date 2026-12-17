package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.md_5.bungee.api.ChatMessageType;
import net.md_5.bungee.api.ProxyServer;
import net.md_5.bungee.api.connection.ProxiedPlayer;
import net.md_5.bungee.api.event.PermissionCheckEvent;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.UUID;

public class BungeePlatformPlayer implements PlatformPlayer {

    private final ProxiedPlayer player;

    public BungeePlatformPlayer(ProxiedPlayer player) {
        this.player = player;
    }

    public ProxiedPlayer getHandle() {
        return player;
    }

    @Override
    public UUID getUniqueId() {
        return player.getUniqueId();
    }

    @Override
    public String getName() {
        return player.getName();
    }

    @Override
    public String getIp() {
        SocketAddress addr = player.getSocketAddress();
        if (addr instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }

    @Override
    public boolean isOnline() {
        return player.isConnected();
    }

    @Override
    public boolean hasPermission(String permission) {
        if (permission == null || permission.isBlank()) {
            return false;
        }
        if (net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(player::hasPermission, permission)) {
            return true;
        }
        if (permission.startsWith("mappleauth.player.")) {
            PermissionCheckEvent event = new PermissionCheckEvent(player, permission, true);
            ProxyServer.getInstance().getPluginManager().callEvent(event);
            return event.hasPermission();
        }
        return false;
    }

    @Override
    public void sendMiniMessage(String miniMessage) {
        player.sendMessage(BungeeMiniMessage.toComponents(miniMessage));
    }

    @Override
    public void kickMiniMessage(String miniMessage) {
        player.disconnect(BungeeMiniMessage.toComponents(miniMessage));
    }

    @Override
    public void showTitleMiniMessage(String title, String subtitle, int fadeInMillis, int stayMillis, int fadeOutMillis) {
        ProxyServer.getInstance().createTitle()
                .title(BungeeMiniMessage.toComponents(title != null ? title : ""))
                .subTitle(BungeeMiniMessage.toComponents(subtitle != null ? subtitle : ""))
                .fadeIn(Math.max(0, fadeInMillis / 50))
                .stay(Math.max(0, stayMillis / 50))
                .fadeOut(Math.max(0, fadeOutMillis / 50))
                .send(player);
    }

    @Override
    public void sendActionBarMiniMessage(String miniMessage) {
        player.sendMessage(ChatMessageType.ACTION_BAR, BungeeMiniMessage.toComponents(miniMessage != null ? miniMessage : ""));
    }

    @Override
    public void clearTitle() {
        ProxyServer.getInstance().createTitle().clear().send(player);
    }
}

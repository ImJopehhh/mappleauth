package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.permission.Tristate;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.UUID;

public class VelocityPlatformPlayer implements PlatformPlayer {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final Player player;

    public VelocityPlatformPlayer(Player player) {
        this.player = player;
    }

    public Player getHandle() {
        return player;
    }

    @Override
    public UUID getUniqueId() {
        return player.getUniqueId();
    }

    @Override
    public String getName() {
        return player.getUsername();
    }

    @Override
    public String getIp() {
        InetSocketAddress addr = player.getRemoteAddress();
        if (addr != null && addr.getAddress() != null) {
            return addr.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }

    @Override
    public boolean isOnline() {
        return player.isActive();
    }

    @Override
    public boolean hasPermission(String permission) {
        if (permission == null || permission.isBlank()) {
            return false;
        }
        Tristate state = player.getPermissionValue(permission);
        if (state != Tristate.UNDEFINED) {
            return state == Tristate.TRUE;
        }
        if (net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(
                node -> player.getPermissionValue(node) == Tristate.TRUE, permission)) {
            return true;
        }
        return permission.startsWith("mappleauth.player.");
    }

    @Override
    public void sendMiniMessage(String miniMessage) {
        player.sendMessage(MM.deserialize(miniMessage != null ? miniMessage : ""));
    }

    @Override
    public void kickMiniMessage(String miniMessage) {
        player.disconnect(MM.deserialize(miniMessage != null ? miniMessage : ""));
    }

    @Override
    public void showTitleMiniMessage(String title, String subtitle, int fadeInMillis, int stayMillis, int fadeOutMillis) {
        Component titleComp = title != null && !title.isEmpty() ? MM.deserialize(title) : Component.empty();
        Component subComp = subtitle != null && !subtitle.isEmpty() ? MM.deserialize(subtitle) : Component.empty();
        Title.Times times = Title.Times.times(
                Duration.ofMillis(Math.max(0, fadeInMillis)),
                Duration.ofMillis(Math.max(0, stayMillis)),
                Duration.ofMillis(Math.max(0, fadeOutMillis))
        );
        player.showTitle(Title.title(titleComp, subComp, times));
    }

    @Override
    public void sendActionBarMiniMessage(String miniMessage) {
        player.sendActionBar(MM.deserialize(miniMessage != null ? miniMessage : ""));
    }

    @Override
    public void clearTitle() {
        player.clearTitle();
    }
}

package net.mappleproject.mappleauth.paper;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.UUID;

public class PaperPlatformPlayer implements PlatformPlayer {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final Player player;

    public PaperPlatformPlayer(MappleAuth plugin, Player player) {
        this.plugin = plugin;
        this.player = player;
    }

    public Player bukkitPlayer() {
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
        InetSocketAddress address = player.getAddress();
        if (address != null && address.getAddress() != null) {
            return address.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }

    @Override
    public boolean isOnline() {
        return player.isOnline();
    }

    @Override
    public boolean hasPermission(String permission) {
        return player.hasPermission(permission);
    }

    @Override
    public void sendMiniMessage(String miniMessage) {
        Component component = (miniMessage == null || miniMessage.isEmpty())
                ? Component.empty()
                : MM.deserialize(miniMessage);
        SchedulerUtil.runEntity(plugin, player, () -> player.sendMessage(component));
    }

    @Override
    public void kickMiniMessage(String miniMessage) {
        Component component = MM.deserialize(miniMessage != null ? miniMessage : "");
        SchedulerUtil.runEntity(plugin, player, () -> player.kick(component));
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
        SchedulerUtil.runEntity(plugin, player, () -> player.showTitle(Title.title(titleComp, subComp, times)));
    }

    @Override
    public void clearTitle() {
        SchedulerUtil.runEntity(plugin, player, player::clearTitle);
    }
}

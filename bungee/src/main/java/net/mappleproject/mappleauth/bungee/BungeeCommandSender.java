package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.md_5.bungee.api.CommandSender;

public class BungeeCommandSender implements PlatformCommandSender {

    private final CommandSender sender;

    public BungeeCommandSender(CommandSender sender) {
        this.sender = sender;
    }

    @Override
    public String getName() {
        return sender.getName();
    }

    @Override
    public boolean hasPermission(String permission) {
        return net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(sender::hasPermission, permission);
    }

    @Override
    public void sendMiniMessage(String miniMessage) {
        sender.sendMessage(BungeeMiniMessage.toComponents(miniMessage));
    }
}

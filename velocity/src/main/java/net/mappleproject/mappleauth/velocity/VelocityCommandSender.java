package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.command.CommandSource;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;

public class VelocityCommandSender implements PlatformCommandSender {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final CommandSource source;
    private final String name;

    public VelocityCommandSender(CommandSource source, String name) {
        this.source = source;
        this.name = name;
    }

    @Override
    public String getName() {
        return name;
    }

    @Override
    public boolean hasPermission(String permission) {
        return net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(source::hasPermission, permission);
    }

    @Override
    public void sendMiniMessage(String miniMessage) {
        source.sendMessage(MM.deserialize(miniMessage != null ? miniMessage : ""));
    }
}

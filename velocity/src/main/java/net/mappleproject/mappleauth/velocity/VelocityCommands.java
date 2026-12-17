package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.SimpleCommand;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.proxy.ProxyCommandProcessor;

import java.util.List;

public final class VelocityCommands {

    private VelocityCommands() {
    }

    public static void registerAll(
            VelocityMappleAuth plugin,
            VelocityPlatformAdapter platform,
            ProxyCommandProcessor processor
    ) {
        CommandManager cm = platform.getProxy().getCommandManager();

        registerMember(cm, plugin, platform, processor, "login", "l");
        registerMember(cm, plugin, platform, processor, "register", "reg");
        registerMember(cm, plugin, platform, processor, "logout");
        registerMember(cm, plugin, platform, processor, "changepassword", "changepw");
        registerMember(cm, plugin, platform, processor, "resetpassword", "resetpw");
        registerMember(cm, plugin, platform, processor, "sync");
        registerMember(cm, plugin, platform, processor, "mappleauth", "mauth");

        SimpleCommand adminCmd = new SimpleCommand() {
            @Override
            public void execute(Invocation invocation) {
                PlatformCommandSender sender = platform.wrapSender(invocation.source());
                processor.executeAdminCommand(sender, invocation.arguments());
            }

            @Override
            public List<String> suggest(Invocation invocation) {
                PlatformCommandSender sender = platform.wrapSender(invocation.source());
                return processor.suggestAdminCommand(sender, invocation.arguments());
            }

            @Override
            public boolean hasPermission(Invocation invocation) {
                PlatformCommandSender sender = platform.wrapSender(invocation.source());
                return processor.canUseAdminCommand(sender);
            }
        };
        cm.register(cm.metaBuilder("mappleauthadmin").aliases("mauthadmin").plugin(plugin).build(), adminCmd);
    }

    private static void registerMember(
            CommandManager cm,
            VelocityMappleAuth plugin,
            VelocityPlatformAdapter platform,
            ProxyCommandProcessor processor,
            String primary,
            String... aliases
    ) {
        SimpleCommand cmd = new SimpleCommand() {
            @Override
            public void execute(Invocation invocation) {
                PlatformCommandSender sender = platform.wrapSender(invocation.source());
                processor.executeMemberCommand(sender, primary, invocation.arguments());
            }

            @Override
            public List<String> suggest(Invocation invocation) {
                return processor.suggestMemberCommand(primary, invocation.arguments());
            }
        };
        cm.register(cm.metaBuilder(primary).aliases(aliases).plugin(plugin).build(), cmd);
    }
}

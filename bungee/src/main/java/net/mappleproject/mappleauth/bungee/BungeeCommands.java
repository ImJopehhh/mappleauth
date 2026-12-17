package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.proxy.ProxyCommandProcessor;
import net.md_5.bungee.api.CommandSender;
import net.md_5.bungee.api.plugin.Command;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.api.plugin.PluginManager;
import net.md_5.bungee.api.plugin.TabExecutor;

public final class BungeeCommands {

    private BungeeCommands() {
    }

    public static void registerAll(Plugin plugin, BungeePlatformAdapter platform, ProxyCommandProcessor processor) {
        PluginManager pm = platform.getProxy().getPluginManager();

        registerMember(pm, plugin, platform, processor, "login", "l");
        registerMember(pm, plugin, platform, processor, "register", "reg");
        registerMember(pm, plugin, platform, processor, "logout");
        registerMember(pm, plugin, platform, processor, "changepassword", "changepw");
        registerMember(pm, plugin, platform, processor, "resetpassword", "resetpw");
        registerMember(pm, plugin, platform, processor, "sync");
        registerMember(pm, plugin, platform, processor, "mappleauth", "mauth");

        pm.registerCommand(plugin, new AdminCommand(platform, processor));
    }

    private static void registerMember(
            PluginManager pm,
            Plugin plugin,
            BungeePlatformAdapter platform,
            ProxyCommandProcessor processor,
            String primary,
            String... aliases
    ) {
        pm.registerCommand(plugin, new MemberCommand(platform, processor, primary, aliases));
    }

    private static final class MemberCommand extends Command implements TabExecutor {
        private final BungeePlatformAdapter platform;
        private final ProxyCommandProcessor processor;
        private final String primary;

        private MemberCommand(
                BungeePlatformAdapter platform,
                ProxyCommandProcessor processor,
                String primary,
                String... aliases
        ) {
            super(primary, null, aliases);
            this.platform = platform;
            this.processor = processor;
            this.primary = primary;
        }

        @Override
        public boolean hasPermission(CommandSender sender) {
            return processor.canUseMemberCommand(platform.wrapSender(sender), primary);
        }

        @Override
        public void execute(CommandSender sender, String[] args) {
            processor.executeMemberCommand(platform.wrapSender(sender), primary, args);
        }

        @Override
        public Iterable<String> onTabComplete(CommandSender sender, String[] args) {
            return processor.suggestMemberCommand(primary, args);
        }
    }

    private static final class AdminCommand extends Command implements TabExecutor {
        private final BungeePlatformAdapter platform;
        private final ProxyCommandProcessor processor;

        private AdminCommand(BungeePlatformAdapter platform, ProxyCommandProcessor processor) {
            super("mappleauthadmin", null, "mauthadmin");
            this.platform = platform;
            this.processor = processor;
        }

        @Override
        public boolean hasPermission(CommandSender sender) {
            return processor.canUseAdminCommand(platform.wrapSender(sender));
        }

        @Override
        public void execute(CommandSender sender, String[] args) {
            processor.executeAdminCommand(platform.wrapSender(sender), args);
        }

        @Override
        public Iterable<String> onTabComplete(CommandSender sender, String[] args) {
            return processor.suggestAdminCommand(platform.wrapSender(sender), args);
        }
    }
}

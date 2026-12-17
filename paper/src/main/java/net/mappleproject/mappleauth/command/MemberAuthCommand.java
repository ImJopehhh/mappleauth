package net.mappleproject.mappleauth.command;

import io.papermc.paper.command.brigadier.BasicCommand;
import io.papermc.paper.command.brigadier.CommandSourceStack;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.PermissionNodes;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import net.mappleproject.mappleauth.util.TabCompleteUtil;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.jetbrains.annotations.NotNull;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

public class MemberAuthCommand {

    private final MappleAuth plugin;

    public MemberAuthCommand(MappleAuth plugin) {
        this.plugin = plugin;
    }

    public BasicCommand forCommand(String commandName) {
        String normalized = commandName.toLowerCase();
        return new BasicCommand() {
            @Override
            public void execute(@NotNull CommandSourceStack source, @NotNull String[] args) {
                handleExecute(source.getSender(), normalized, args);
            }

            @Override
            public @NotNull Collection<String> suggest(@NotNull CommandSourceStack source, @NotNull String[] args) {
                return handleSuggest(normalized, args);
            }
        };
    }

    private boolean hasPermission(Player player, String subPerm) {
        return player.isOp() || PermissionNodes.hasHierarchicalPermission(player::hasPermission, subPerm);
    }

    private static final java.util.Set<String> ADMIN_SUBCOMMANDS = java.util.Set.of(
            "reload", "info", "log", "logs", "password", "unregister", "lock", "unlock",
            "forcelink", "unlink", "alts", "checkip", "exemptalt"
    );

    private void handleExecute(CommandSender sender, String cmdName, String[] args) {
        boolean isRootMauth = cmdName.equals("mappleauth") || cmdName.equals("mauth");
        if (isRootMauth) {
            if (!(sender instanceof Player)) {
                if (args.length == 0 || args[0].equalsIgnoreCase("help")) {
                    new AdminAuthCommand(plugin).executeFromSender(sender, new String[0]);
                    return;
                }
                String sub = args[0].toLowerCase(java.util.Locale.ROOT);
                if (sub.equals("profile") || ADMIN_SUBCOMMANDS.contains(sub)) {
                    new AdminAuthCommand(plugin).executeFromSender(sender, args);
                    return;
                }
                PaperChatUI.sendError(sender, "This command can only be executed by players in-game!");
                return;
            }
            if (args.length >= 1) {
                String sub = args[0].toLowerCase(java.util.Locale.ROOT);
                if (ADMIN_SUBCOMMANDS.contains(sub) || (sub.equals("profile") && args.length >= 2)) {
                    new AdminAuthCommand(plugin).executeFromSender(sender, args);
                    return;
                }
            }
        }

        if (!(sender instanceof Player player)) {
            sender.sendMessage("This command can only be executed by players in-game!");
            return;
        }

        if (plugin.isDatabaseLockdown()) {
            PaperChatUI.sendError(player, "The authentication service is temporarily unavailable. Please contact an administrator.");
            return;
        }

        if (plugin.isProxyBridgeMode() || plugin.isProxyGuardOnlyMode()) {
            PaperChatUI.sendInfo(player, "Authentication is managed by the Proxy. Use the standard command without a namespace prefix.");
            return;
        }

        // 1. Direct Shortcuts (/login, /l)
        if (cmdName.equals("login") || cmdName.equals("l")) {
            if (!hasPermission(player, PermissionNodes.PLAYER_LOGIN)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 1) {
                PaperChatUI.sendError(player, "Usage: /login <password>");
                return;
            }
            plugin.getAuthService().login(plugin.wrapPlayer(player), args[0]);
            return;
        }

        // 2. Direct Shortcuts (/register, /reg)
        if (cmdName.equals("register") || cmdName.equals("reg")) {
            if (!hasPermission(player, PermissionNodes.PLAYER_REGISTER)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 2) {
                PaperChatUI.sendError(player, "Usage: /register <password> <confirmPassword>");
                return;
            }
            plugin.getAuthService().register(plugin.wrapPlayer(player), args[0], args[1]);
            return;
        }

        // 3. Direct Shortcuts (/logout)
        if (cmdName.equals("logout")) {
            if (!hasPermission(player, PermissionNodes.PLAYER_LOGOUT)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            plugin.getAuthService().logout(plugin.wrapPlayer(player));
            return;
        }

        // 4. Direct Shortcuts (/changepassword, /changepw)
        if (cmdName.equals("changepassword") || cmdName.equals("changepw")) {
            if (!hasPermission(player, PermissionNodes.PLAYER_CHANGEPASSWORD)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 2) {
                PaperChatUI.sendError(player, "Usage: /changepassword <oldPassword> <newPassword>");
                return;
            }
            plugin.getAuthService().changePassword(plugin.wrapPlayer(player), args[0], args[1]);
            return;
        }

        // 4b. Direct Shortcuts (/resetpassword, /resetpw)
        if (cmdName.equals("resetpassword") || cmdName.equals("resetpw")) {
            if (!hasPermission(player, PermissionNodes.PLAYER_RESETPASSWORD)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 3) {
                PaperChatUI.sendError(player, "Usage: /resetpassword <code> <newpassword> <repeatpassword>");
                return;
            }
            plugin.getAuthService().resetPasswordWithCode(plugin.wrapPlayer(player), args[0], args[1], args[2]);
            return;
        }

        // 5. Direct Shortcuts (/sync)
        if (cmdName.equals("sync")) {
            boolean wantsUnlink = args.length > 0 && args[0].equalsIgnoreCase("unlink");
            if (!hasPermission(player, wantsUnlink ? PermissionNodes.PLAYER_SYNC_UNLINK : PermissionNodes.PLAYER_SYNC_LINK)) {
                PaperChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            handleSync(player, args);
            return;
        }

        // 6. Main Member Command: /mappleauth, /mauth
        if (args.length == 0) {
            sendMemberHelp(player);
            return;
        }

        String sub = args[0].toLowerCase();
        switch (sub) {
            case "login" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_LOGIN)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 2) {
                    PaperChatUI.sendError(player, "Usage: /mauth login <password>");
                    return;
                }
                plugin.getAuthService().login(plugin.wrapPlayer(player), args[1]);
            }
            case "register" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_REGISTER)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 3) {
                    PaperChatUI.sendError(player, "Usage: /mauth register <password> <confirmPassword>");
                    return;
                }
                plugin.getAuthService().register(plugin.wrapPlayer(player), args[1], args[2]);
            }
            case "logout" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_LOGOUT)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                plugin.getAuthService().logout(plugin.wrapPlayer(player));
            }
            case "changepassword", "changepw" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_CHANGEPASSWORD)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 3) {
                    PaperChatUI.sendError(player, "Usage: /mauth changepassword <oldPassword> <newPassword>");
                    return;
                }
                plugin.getAuthService().changePassword(plugin.wrapPlayer(player), args[1], args[2]);
            }
            case "resetpassword", "resetpw" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_RESETPASSWORD)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 4) {
                    PaperChatUI.sendError(player, "Usage: /mauth resetpassword <code> <newpassword> <repeatpassword>");
                    return;
                }
                plugin.getAuthService().resetPasswordWithCode(plugin.wrapPlayer(player), args[1], args[2], args[3]);
            }
            case "profile" -> {
                if (!hasPermission(player, PermissionNodes.PLAYER_PROFILE)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                handleProfile(player);
            }
            case "sync" -> {
                String[] syncArgs = args.length > 1 ? java.util.Arrays.copyOfRange(args, 1, args.length) : new String[0];
                boolean wantsUnlink = syncArgs.length > 0 && syncArgs[0].equalsIgnoreCase("unlink");
                if (!hasPermission(player, wantsUnlink ? PermissionNodes.PLAYER_SYNC_UNLINK : PermissionNodes.PLAYER_SYNC_LINK)) {
                    PaperChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                handleSync(player, syncArgs);
            }
            default -> sendMemberHelp(player);
        }
    }

    private void handleSync(Player player, String[] args) {
        if (plugin.getBedrockSyncService() == null) {
            PaperChatUI.sendError(player, "Account synchronization is disabled because Floodgate is not active on this server.");
            return;
        }

        var wrapped = plugin.wrapPlayer(player);
        if (args.length == 0) {
            plugin.getBedrockSyncService().showSyncInfo(wrapped);
            return;
        }

        String firstArg = args[0];
        if (firstArg.equalsIgnoreCase("unlink")) {
            plugin.getBedrockSyncService().unlinkJavaAccount(wrapped);
            return;
        }

        boolean isBedrock = plugin.getFloodgateService().isBedrockPlayer(player.getUniqueId());
        if (isBedrock) {
            if (firstArg.length() == 6 && firstArg.matches("\\d{6}")) {
                plugin.getBedrockSyncService().confirmBedrockSync(wrapped, firstArg);
            } else {
                plugin.getBedrockSyncService().initiateBedrockSync(wrapped, firstArg);
            }
        } else {
            if (firstArg.length() == 6 && firstArg.matches("\\d{6}")) {
                plugin.getBedrockSyncService().confirmJavaSync(wrapped, firstArg);
            } else {
                plugin.getBedrockSyncService().initiateJavaSync(wrapped, firstArg);
            }
        }
    }

    private void handleProfile(Player player) {
        plugin.getAuthRepository().findByUuid(player.getUniqueId()).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                PaperChatUI.sendError(player, "Profile data not found.");
                return;
            }

            AuthPlayer authPlayer = optPlayer.get();
            java.util.Optional<net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink> optLink =
                    plugin.getBedrockSyncService() != null ? plugin.getBedrockSyncService().getCachedLinkByJavaUuid(player.getUniqueId()) : java.util.Optional.empty();

            SchedulerUtil.runEntity(plugin, player, () -> {
                PaperChatUI.sendHeader(player, "MAPPLEAUTH", "YOUR ACCOUNT PROFILE");
                PaperChatUI.sendItem(player, "Account Name", "<yellow>" + authPlayer.getUsername() + "</yellow>");
                PaperChatUI.sendItem(player, "Account Type", ChatUI.formatAccountType(authPlayer.getAccountType()));
                PaperChatUI.sendItem(player, "Registration Status", authPlayer.isRegistered() ? "<green>Registered</green>" : "<red>Not Registered</red>");

                if (authPlayer.getSessionExpiry() != null && player.getAddress() != null && authPlayer.isSessionActive(player.getAddress().getAddress().getHostAddress())) {
                    PaperChatUI.sendItem(player, "Auto-Login Session", "<green>Active</green>");
                } else {
                    PaperChatUI.sendItem(player, "Auto-Login Session", "<gray>Inactive</gray>");
                }

                if (optLink.isPresent()) {
                    net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink link = optLink.get();
                    PaperChatUI.sendItem(player, "Bedrock Link", "<green>Linked to " + link.bedrockName() + "</green>");
                } else {
                    PaperChatUI.sendItem(player, "Bedrock Link", "<gray>Not Linked (/sync)</gray>");
                }

                PaperChatUI.sendItem(player, "Last Login", "<white>" + (authPlayer.getLastLogin() != null ? authPlayer.getLastLogin().toString() : "-") + "</white>");
                PaperChatUI.sendFooter(player);
            });
        });
    }

    private void sendMemberHelp(Player player) {
        PaperChatUI.sendHeader(player, "MAPPLEAUTH", "PLAYER COMMANDS");
        PaperChatUI.sendItem(player, "/login <password>", "<gray>Log in to your account</gray>");
        PaperChatUI.sendItem(player, "/register <pw> <pw>", "<gray>Register a new account</gray>");
        PaperChatUI.sendItem(player, "/logout", "<gray>Log out and end active session</gray>");
        PaperChatUI.sendItem(player, "/changepassword <old> <new>", "<gray>Change your account password</gray>");
        PaperChatUI.sendItem(player, "/resetpassword <code> <new> <repeat>", "<gray>Reset forgotten password with reset code</gray>");
        PaperChatUI.sendItem(player, "/sync [code|name|unlink]", "<gray>Synchronize Bedrock and Java accounts</gray>");
        PaperChatUI.sendItem(player, "/mauth profile", "<gray>View your account profile</gray>");
        PaperChatUI.sendFooter(player);
    }

    private List<String> handleSuggest(String cmdName, String[] args) {
        List<String> candidates = new ArrayList<>();
        String current = TabCompleteUtil.lastArg(args);
        if (cmdName.equals("mappleauth") || cmdName.equals("mauth")) {
            if (args.length <= 1) {
                candidates.add("login");
                candidates.add("register");
                candidates.add("logout");
                candidates.add("changepassword");
                candidates.add("resetpassword");
                candidates.add("profile");
                candidates.add("sync");
            }
        } else if (cmdName.equals("sync") && args.length <= 1) {
            candidates.add("unlink");
        }
        return TabCompleteUtil.filterAndSort(candidates, current);
    }
}

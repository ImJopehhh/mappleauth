package net.mapple.auth.command;

import net.mapple.auth.MappleAuth;
import net.mapple.auth.model.AuthPlayer;
import net.mapple.auth.util.ChatUI;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;

import java.util.ArrayList;
import java.util.List;

public class MemberAuthCommand implements CommandExecutor, TabCompleter {

    private final MappleAuth plugin;

    public MemberAuthCommand(MappleAuth plugin) {
        this.plugin = plugin;
    }

    private boolean hasPermission(Player player, String subPerm) {
        return player.hasPermission("mappleauth.player.*") || player.hasPermission(subPerm) || player.isOp();
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage("This command can only be executed by players in-game!");
            return true;
        }

        String cmdName = command.getName().toLowerCase();

        // 1. Direct Shortcuts (/login, /l)
        if (cmdName.equals("login") || cmdName.equals("l")) {
            if (!hasPermission(player, "mappleauth.player.login")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return true;
            }
            if (args.length < 1) {
                ChatUI.sendError(player, "Usage: /login <password>");
                return true;
            }
            plugin.getAuthService().login(player, args[0]);
            return true;
        }

        // 2. Direct Shortcuts (/register, /reg)
        if (cmdName.equals("register") || cmdName.equals("reg")) {
            if (!hasPermission(player, "mappleauth.player.register")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return true;
            }
            if (args.length < 2) {
                ChatUI.sendError(player, "Usage: /register <password> <confirmPassword>");
                return true;
            }
            plugin.getAuthService().register(player, args[0], args[1]);
            return true;
        }

        // 3. Direct Shortcuts (/logout)
        if (cmdName.equals("logout")) {
            if (!hasPermission(player, "mappleauth.player.logout")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return true;
            }
            plugin.getAuthService().logout(player);
            return true;
        }

        // 4. Direct Shortcuts (/sync)
        if (cmdName.equals("sync")) {
            if (!hasPermission(player, "mappleauth.player.sync")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return true;
            }
            handleSync(player, args);
            return true;
        }

        // 5. Direct Shortcuts (/changepassword, /changepw)
        if (cmdName.equals("changepassword") || cmdName.equals("changepw")) {
            if (!hasPermission(player, "mappleauth.player.changepassword")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return true;
            }
            if (args.length < 2) {
                ChatUI.sendError(player, "Usage: /changepassword <oldPassword> <newPassword>");
                return true;
            }
            plugin.getAuthService().changePassword(player, args[0], args[1]);
            return true;
        }

        // 6. Main Member Command: /mappleauth, /mauth
        if (args.length == 0) {
            sendMemberHelp(player);
            return true;
        }

        String sub = args[0].toLowerCase();
        switch (sub) {
            case "login" -> {
                if (!hasPermission(player, "mappleauth.player.login")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(player, "Usage: /mauth login <password>");
                    return true;
                }
                plugin.getAuthService().login(player, args[1]);
            }
            case "register" -> {
                if (!hasPermission(player, "mappleauth.player.register")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                if (args.length < 3) {
                    ChatUI.sendError(player, "Usage: /mauth register <password> <confirmPassword>");
                    return true;
                }
                plugin.getAuthService().register(player, args[1], args[2]);
            }
            case "logout" -> {
                if (!hasPermission(player, "mappleauth.player.logout")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                plugin.getAuthService().logout(player);
            }
            case "changepassword", "changepw" -> {
                if (!hasPermission(player, "mappleauth.player.changepassword")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                if (args.length < 3) {
                    ChatUI.sendError(player, "Usage: /mauth changepassword <oldPassword> <newPassword>");
                    return true;
                }
                plugin.getAuthService().changePassword(player, args[1], args[2]);
            }
            case "profile" -> {
                if (!hasPermission(player, "mappleauth.player.profile")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                handleProfile(player);
            }
            case "sync" -> {
                if (!hasPermission(player, "mappleauth.player.sync")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return true;
                }
                String[] syncArgs = new String[args.length - 1];
                System.arraycopy(args, 1, syncArgs, 0, args.length - 1);
                handleSync(player, syncArgs);
            }
            default -> sendMemberHelp(player);
        }

        return true;
    }

    private void handleProfile(Player player) {
        plugin.getAuthRepository().findByUuid(player.getUniqueId()).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(player, "Profile data not found.");
                return;
            }

            AuthPlayer authPlayer = optPlayer.get();
            plugin.getBedrockSyncRepository().findLinkByJavaUuid(player.getUniqueId()).thenAccept(optLink -> {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    ChatUI.sendHeader(player, "MAPPLEAUTH", "YOUR ACCOUNT PROFILE");
                    ChatUI.sendItem(player, "Account Name", "<yellow>" + authPlayer.getUsername() + "</yellow>");
                    ChatUI.sendItem(player, "UUID", "<gray>" + authPlayer.getUuid() + "</gray>");
                    ChatUI.sendItem(player, "Account Type", authPlayer.isOfficial() ? "<gold>OFFICIAL (Microsoft)</gold>" : (authPlayer.isBedrock() ? "<green>BEDROCK</green>" : "<yellow>CRACK (Offline)</yellow>"));
                    ChatUI.sendItem(player, "Registration Status", authPlayer.isRegistered() ? "<green>Registered</green>" : "<red>Not Registered</red>");

                    if (authPlayer.getSessionExpiry() != null && player.getAddress() != null && authPlayer.isSessionActive(player.getAddress().getAddress().getHostAddress())) {
                        ChatUI.sendItem(player, "Auto-Login Session", "<green>Active</green>");
                    } else {
                        ChatUI.sendItem(player, "Auto-Login Session", "<gray>Inactive</gray>");
                    }

                    if (optLink.isPresent()) {
                        ChatUI.sendItem(player, "Bedrock Link (SJB)", "<green>" + optLink.get().bedrockName() + " (" + optLink.get().bedrockXuid() + ")</green>");
                    } else {
                        ChatUI.sendItem(player, "Bedrock Link (SJB)", "<gray>Not Linked</gray>");
                    }

                    ChatUI.sendItem(player, "Last Login", "<white>" + (authPlayer.getLastLogin() != null ? authPlayer.getLastLogin().toString() : "-") + "</white>");
                    ChatUI.sendFooter(player);
                });
            });
        });
    }

    private void handleSync(Player player, String[] args) {
        if (args.length == 0) {
            plugin.getBedrockSyncService().showSyncInfo(player);
            return;
        }

        String arg = args[0];
        if (arg.equalsIgnoreCase("unlink")) {
            plugin.getBedrockSyncService().unlinkJavaAccount(player);
            return;
        }

        // If argument is 6-digit numeric token -> Confirm Sync from Java
        if (arg.matches("^\\d{6}$")) {
            plugin.getBedrockSyncService().confirmJavaSync(player, arg);
            return;
        }

        // Initiator Bedrock requests sync to Java player
        plugin.getBedrockSyncService().initiateBedrockSync(player, arg);
    }

    private void sendMemberHelp(Player player) {
        ChatUI.sendHeader(player, "MAPPLEAUTH", "PLAYER COMMANDS");
        ChatUI.sendItem(player, "/login <password>", "<gray>Log in to your account</gray>");
        ChatUI.sendItem(player, "/register <pw> <pw>", "<gray>Register a new account</gray>");
        ChatUI.sendItem(player, "/logout", "<gray>Log out and end active session</gray>");
        ChatUI.sendItem(player, "/changepassword <old> <new>", "<gray>Change your account password</gray>");
        ChatUI.sendItem(player, "/mauth profile", "<gray>View your account profile</gray>");
        ChatUI.sendItem(player, "/sync [token|targetJava]", "<gray>Link Java and Bedrock accounts</gray>");
        ChatUI.sendFooter(player);
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String label, String[] args) {
        List<String> completions = new ArrayList<>();
        String cmdName = command.getName().toLowerCase();

        if (cmdName.equals("mappleauth") || cmdName.equals("mauth")) {
            if (args.length == 1) {
                completions.add("login");
                completions.add("register");
                completions.add("logout");
                completions.add("changepassword");
                completions.add("profile");
                completions.add("sync");
            }
        } else if (cmdName.equals("sync")) {
            if (args.length == 1) {
                completions.add("unlink");
                for (Player p : plugin.getServer().getOnlinePlayers()) {
                    completions.add(p.getName());
                }
            }
        }

        return completions;
    }
}

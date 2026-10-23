package net.mapple.auth.command;

import net.mapple.auth.MappleAuth;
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

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage("Perintah ini hanya dapat dijalankan oleh pemain di dalam server!");
            return true;
        }

        String cmdName = command.getName().toLowerCase();

        // 1. Direct Shortcuts (/login, /l)
        if (cmdName.equals("login") || cmdName.equals("l")) {
            if (args.length < 1) {
                ChatUI.sendError(player, "Penggunaan: /login <password>");
                return true;
            }
            plugin.getAuthService().login(player, args[0]);
            return true;
        }

        // 2. Direct Shortcuts (/register, /reg)
        if (cmdName.equals("register") || cmdName.equals("reg")) {
            if (args.length < 2) {
                ChatUI.sendError(player, "Penggunaan: /register <password> <confirmPassword>");
                return true;
            }
            plugin.getAuthService().register(player, args[0], args[1]);
            return true;
        }

        // 3. Direct Shortcuts (/logout)
        if (cmdName.equals("logout")) {
            plugin.getAuthService().logout(player);
            return true;
        }

        // 4. Direct Shortcuts (/sync)
        if (cmdName.equals("sync")) {
            handleSync(player, args);
            return true;
        }

        // 5. Direct Shortcuts (/changepw, /changepassword)
        if (cmdName.equals("changepw") || cmdName.equals("changepassword")) {
            if (args.length < 2) {
                ChatUI.sendError(player, "Penggunaan: /changepw <kataSandiLama> <kataSandiBaru>");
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
                if (args.length < 2) {
                    ChatUI.sendError(player, "Penggunaan: /mauth login <password>");
                    return true;
                }
                plugin.getAuthService().login(player, args[1]);
            }
            case "register" -> {
                if (args.length < 3) {
                    ChatUI.sendError(player, "Penggunaan: /mauth register <password> <confirmPassword>");
                    return true;
                }
                plugin.getAuthService().register(player, args[1], args[2]);
            }
            case "logout" -> {
                plugin.getAuthService().logout(player);
            }
            case "changepw", "changepassword" -> {
                if (args.length < 3) {
                    ChatUI.sendError(player, "Penggunaan: /mauth changepw <kataSandiLama> <kataSandiBaru>");
                    return true;
                }
                plugin.getAuthService().changePassword(player, args[1], args[2]);
            }
            case "sync" -> {
                String[] syncArgs = new String[args.length - 1];
                System.arraycopy(args, 1, syncArgs, 0, args.length - 1);
                handleSync(player, syncArgs);
            }
            default -> sendMemberHelp(player);
        }

        return true;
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

        // Jika argumen berupa 6 digit angka -> Konfirmasi Sync dari Java
        if (arg.matches("^\\d{6}$")) {
            plugin.getBedrockSyncService().confirmJavaSync(player, arg);
            return;
        }

        // Jika bukan angka -> Bedrock initiator meminta sync ke akun Java target
        plugin.getBedrockSyncService().initiateBedrockSync(player, arg);
    }

    private void sendMemberHelp(Player player) {
        ChatUI.sendHeader(player, "MAPPLEAUTH", "PERINTAH MEMBER");
        ChatUI.sendItem(player, "/login <password>", "<gray>Masuk ke akun terdaftar</gray>");
        ChatUI.sendItem(player, "/register <pw> <pw>", "<gray>Mendaftar akun baru</gray>");
        ChatUI.sendItem(player, "/logout", "<gray>Keluar dan cabut sesi auto-login</gray>");
        ChatUI.sendItem(player, "/changepw <old> <new>", "<gray>Mengubah kata sandi akun</gray>");
        ChatUI.sendItem(player, "/sync [token|targetJava]", "<gray>Sinkronisasi akun Java-Bedrock</gray>");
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
                completions.add("changepw");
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

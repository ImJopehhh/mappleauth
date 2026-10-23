package net.mapple.auth.command;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.model.AuthPlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;

import java.util.ArrayList;
import java.util.List;

public class MappleAuthCommand implements CommandExecutor, TabCompleter {

    private final MappleAuth plugin;
    private final MiniMessage miniMessage = MiniMessage.miniMessage();

    public MappleAuthCommand(MappleAuth plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission("mappleauth.admin")) {
            sender.sendMessage(miniMessage.deserialize("<red>Anda tidak memiliki izin untuk menggunakan perintah ini."));
            return true;
        }

        if (args.length == 0) {
            sender.sendMessage(miniMessage.deserialize("<dark_gray>--- <gradient:#f5af19:#e17055><bold>MappleAuth Commands</bold></gradient> ---</dark_gray>"));
            sender.sendMessage(miniMessage.deserialize("<color:#ffa502>/mappleauth info <player></color> <gray>- Cek status otentikasi akun</gray>"));
            sender.sendMessage(miniMessage.deserialize("<color:#ffa502>/mappleauth reload</color> <gray>- Reload konfigurasi</gray>"));
            return true;
        }

        if (args[0].equalsIgnoreCase("reload")) {
            plugin.reloadConfig();
            sender.sendMessage(miniMessage.deserialize("<dark_gray>[<gradient:#f5af19:#e17055><bold>MappleAuth</bold></gradient>]</dark_gray> <gold>Konfigurasi MappleAuth berhasil dimuat ulang!</gold>"));
            return true;
        }

        if (args[0].equalsIgnoreCase("info") && args.length >= 2) {
            String target = args[1];
            plugin.getAuthRepository().findByUsername(target).thenAccept(optPlayer -> {
                if (optPlayer.isEmpty()) {
                    sender.sendMessage(miniMessage.deserialize("<dark_gray>[<gradient:#f5af19:#e17055><bold>MappleAuth</bold></gradient>]</dark_gray> <red>Pemain <yellow>" + target + "</yellow> belum pernah terdaftar di database.</red>"));
                    return;
                }
                AuthPlayer player = optPlayer.get();
                sender.sendMessage(miniMessage.deserialize("<dark_gray>--- <gradient:#f5af19:#e17055><bold>Informasi Akun: " + player.getUsername() + "</bold></gradient> ---</dark_gray>"));
                sender.sendMessage(miniMessage.deserialize("<gray>UUID: <yellow>" + player.getUuid() + "</yellow></gray>"));
                sender.sendMessage(miniMessage.deserialize("<gray>Tipe Akun: " + (player.isOfficial() ? "<gold><bold>OFFICIAL</bold></gold>" : "<yellow><bold>CRACK</bold></yellow>")));
                sender.sendMessage(miniMessage.deserialize("<gray>IP Terakhir: <white>" + player.getLastIp() + "</white></gray>"));
                sender.sendMessage(miniMessage.deserialize("<gray>Login Terakhir: <white>" + player.getLastLogin() + "</white></gray>"));
            });
            return true;
        }

        sender.sendMessage(miniMessage.deserialize("<red>Argumen tidak dikenali. Ketik <yellow>/mappleauth</yellow> untuk bantuan."));
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String label, String[] args) {
        List<String> completions = new ArrayList<>();
        if (!sender.hasPermission("mappleauth.admin")) return completions;

        if (args.length == 1) {
            completions.add("info");
            completions.add("reload");
        }
        return completions;
    }
}

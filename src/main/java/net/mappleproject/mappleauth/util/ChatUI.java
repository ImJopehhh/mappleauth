package net.mappleproject.mappleauth.util;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.command.CommandSender;

/**
 * Utilitas format teks chat resmi MappleAuth sesuai pedoman CHAT_OUTPUT_AND_DIALOG_STANDARDS.md
 */
public final class ChatUI {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    private static final String DIVIDER = "<dark_gray><st>----------------------------------------</st></dark_gray>";

    private ChatUI() {}

    public static void sendHeader(CommandSender sender, String title, String subtitle) {
        sender.sendMessage(Component.empty());
        sender.sendMessage(MM.deserialize(DIVIDER));
        sender.sendMessage(MM.deserialize("  <gradient:#f5af19:#e17055><bold>" + title + "</bold></gradient> <dark_gray>•</dark_gray> <color:#f5f6fa><b>" + subtitle + "</b></color>"));
        sender.sendMessage(MM.deserialize(DIVIDER));
    }

    public static void sendItem(CommandSender sender, String label, String value) {
        sender.sendMessage(MM.deserialize("  <color:#ffa502>»</color> <gray>" + label + ":</gray> " + value));
    }

    public static void sendRawLine(CommandSender sender, String line) {
        sender.sendMessage(MM.deserialize("  " + line));
    }

    public static void sendFooter(CommandSender sender) {
        sender.sendMessage(MM.deserialize(DIVIDER));
        sender.sendMessage(Component.empty());
    }

    public static void sendSuccess(CommandSender sender, String message) {
        sender.sendMessage(MM.deserialize("<color:#2ed573>»</color> <color:#2ed573><b>SUCCESS:</b></color> <white>" + message + "</white>"));
    }

    public static void sendError(CommandSender sender, String message) {
        sender.sendMessage(MM.deserialize("<color:#ff4757>»</color> <color:#ff4757><b>ERROR:</b></color> <white>" + message + "</white>"));
    }

    public static void sendWarning(CommandSender sender, String message) {
        sender.sendMessage(MM.deserialize("<color:#ffa502>»</color> <color:#ffa502><b>WARNING:</b></color> <white>" + message + "</white>"));
    }

    public static void sendInfo(CommandSender sender, String message) {
        sender.sendMessage(MM.deserialize("<color:#00c6ff>»</color> <color:#00c6ff><b>INFO:</b></color> <white>" + message + "</white>"));
    }
}

package net.mappleproject.mappleauth.util;

import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;

/**
 * Utilitas format teks chat resmi MappleAuth sesuai pedoman CHAT_OUTPUT_AND_DIALOG_STANDARDS.md
 */
public final class ChatUI {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    private static final String DIVIDER = "<dark_gray><st>----------------------------------------</st></dark_gray>";

    private ChatUI() {}

    public static String formatHeaderTitle(String title, String subtitle) {
        return "  <gradient:#f5af19:#e17055><bold>" + title + "</bold></gradient> <dark_gray>•</dark_gray> <color:#f5f6fa><b>" + subtitle + "</b></color>";
    }

    public static String formatItem(String label, String value) {
        return "  <color:#ffa502>»</color> <gray>" + label + ":</gray> " + value;
    }

    public static String formatSuccess(String message) {
        return "<color:#2ed573>»</color> <color:#2ed573><b>SUCCESS:</b></color> <white>" + message + "</white>";
    }

    public static String formatError(String message) {
        return "<color:#ff4757>»</color> <color:#ff4757><b>ERROR:</b></color> <white>" + message + "</white>";
    }

    public static String formatWarning(String message) {
        return "<color:#ffa502>»</color> <color:#ffa502><b>WARNING:</b></color> <white>" + message + "</white>";
    }

    public static String formatInfo(String message) {
        return "<color:#00c6ff>»</color> <color:#00c6ff><b>INFO:</b></color> <white>" + message + "</white>";
    }

    public static void sendHeader(Audience sender, String title, String subtitle) {
        sender.sendMessage(Component.empty());
        sender.sendMessage(MM.deserialize(DIVIDER));
        sender.sendMessage(MM.deserialize(formatHeaderTitle(title, subtitle)));
        sender.sendMessage(MM.deserialize(DIVIDER));
    }

    public static void sendHeader(PlatformCommandSender sender, String title, String subtitle) {
        sender.sendMiniMessage("");
        sender.sendMiniMessage(DIVIDER);
        sender.sendMiniMessage(formatHeaderTitle(title, subtitle));
        sender.sendMiniMessage(DIVIDER);
    }

    public static void sendItem(Audience sender, String label, String value) {
        sender.sendMessage(MM.deserialize(formatItem(label, value)));
    }

    public static void sendItem(PlatformCommandSender sender, String label, String value) {
        sender.sendMiniMessage(formatItem(label, value));
    }

    public static void sendRawLine(Audience sender, String line) {
        sender.sendMessage(MM.deserialize("  " + line));
    }

    public static void sendRawLine(PlatformCommandSender sender, String line) {
        sender.sendMiniMessage("  " + line);
    }

    public static void sendFooter(Audience sender) {
        sender.sendMessage(MM.deserialize(DIVIDER));
        sender.sendMessage(Component.empty());
    }

    public static void sendFooter(PlatformCommandSender sender) {
        sender.sendMiniMessage(DIVIDER);
        sender.sendMiniMessage("");
    }

    public static void sendSuccess(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(formatSuccess(message)));
    }

    public static void sendSuccess(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatSuccess(message));
    }

    public static void sendError(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(formatError(message)));
    }

    public static void sendError(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatError(message));
    }

    public static void sendWarning(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(formatWarning(message)));
    }

    public static void sendWarning(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatWarning(message));
    }

    public static void sendInfo(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(formatInfo(message)));
    }

    public static void sendInfo(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatInfo(message));
    }
}

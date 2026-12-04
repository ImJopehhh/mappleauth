package net.mappleproject.mappleauth.util;

import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;

/**
 * Paper Adventure adapter for {@link ChatUI}.
 */
public final class PaperChatUI {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private PaperChatUI() {
    }

    public static void sendHeader(Audience sender, String title, String subtitle) {
        sender.sendMessage(Component.empty());
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
        sender.sendMessage(MM.deserialize(ChatUI.formatHeaderTitle(title, subtitle)));
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
    }

    public static void sendItem(Audience sender, String label, String value) {
        sender.sendMessage(MM.deserialize(ChatUI.formatItem(label, value)));
    }

    public static void sendRawLine(Audience sender, String line) {
        sender.sendMessage(MM.deserialize("  " + line));
    }

    public static void sendFooter(Audience sender) {
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
        sender.sendMessage(Component.empty());
    }

    public static void sendSuccess(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatSuccess(message)));
    }

    public static void sendError(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatError(message)));
    }

    public static void sendWarning(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatWarning(message)));
    }

    public static void sendInfo(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatInfo(message)));
    }
}

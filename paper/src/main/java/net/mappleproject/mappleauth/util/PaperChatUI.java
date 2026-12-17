package net.mappleproject.mappleauth.util;

import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.service.UpdateCheckerService;
import net.mappleproject.mappleauth.service.UpdateCheckerService.UpdateCheckResult;
import org.bukkit.entity.Player;

/**
 * Paper Adventure adapter for {@link ChatUI}.
 * Automatically switches to Bedrock-safe legacy color formatting for Geyser/Floodgate players.
 */
public final class PaperChatUI {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private PaperChatUI() {
    }

    public static boolean isBedrockAudience(Audience sender) {
        if (!(sender instanceof Player player)) {
            return false;
        }
        if (FloodgateService.isFloodgateUuidFormat(player.getUniqueId())) {
            return true;
        }
        MappleAuth plugin = MappleAuth.getInstance();
        return plugin != null && plugin.isBedrockPlayer(player.getUniqueId());
    }

    public static void sendHeader(Audience sender, String title, String subtitle) {
        boolean bedrock = isBedrockAudience(sender);
        sender.sendMessage(Component.empty());
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
        sender.sendMessage(MM.deserialize(ChatUI.formatHeaderTitle(title, subtitle, bedrock)));
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
    }

    public static void sendItem(Audience sender, String label, String value) {
        sender.sendMessage(MM.deserialize(ChatUI.formatItem(label, value, isBedrockAudience(sender))));
    }

    public static void sendRawLine(Audience sender, String line) {
        sender.sendMessage(MM.deserialize("  " + line));
    }

    public static void sendFooter(Audience sender) {
        sender.sendMessage(MM.deserialize(ChatUI.DIVIDER));
        sender.sendMessage(Component.empty());
    }

    public static void sendSuccess(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatSuccess(message, isBedrockAudience(sender))));
    }

    public static void sendError(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatError(message, isBedrockAudience(sender))));
    }

    public static void sendWarning(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatWarning(message, isBedrockAudience(sender))));
    }

    public static void sendInfo(Audience sender, String message) {
        sender.sendMessage(MM.deserialize(ChatUI.formatInfo(message, isBedrockAudience(sender))));
    }

    public static void sendUpdateNotification(Player player, UpdateCheckResult result, String nodeLabel) {
        if (player == null || !player.isOnline()) {
            return;
        }
        boolean bedrock = isBedrockAudience(player);
        for (String line : UpdateCheckerService.buildAdminNotificationLines(result, nodeLabel, bedrock)) {
            player.sendMessage(MM.deserialize(line));
        }
    }
}

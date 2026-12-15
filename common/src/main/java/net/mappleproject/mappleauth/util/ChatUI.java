package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;

import java.util.UUID;
import java.util.function.Predicate;

/**
 * Shared MiniMessage chat formatting helpers compliant with CHAT_OUTPUT_AND_DIALOG_STANDARDS.md.
 * Automatically avoids RGB gradients and hex colors for Bedrock (Geyser/Floodgate) clients.
 */
public final class ChatUI {

    public static final String DIVIDER = "<dark_gray><st>----------------------------------------</st></dark_gray>";
    private static volatile Predicate<UUID> bedrockUuidResolver;

    private ChatUI() {
    }

    public static void setBedrockUuidResolver(Predicate<UUID> resolver) {
        bedrockUuidResolver = resolver;
    }

    public static boolean isBedrockSender(PlatformCommandSender sender) {
        if (!(sender instanceof PlatformPlayer player)) {
            return false;
        }
        UUID uuid = player.getUniqueId();
        if (FloodgateService.isFloodgateUuidFormat(uuid)) {
            return true;
        }
        Predicate<UUID> resolver = bedrockUuidResolver;
        return resolver != null && uuid != null && resolver.test(uuid);
    }

    public static String formatHeaderTitle(String title, String subtitle) {
        return formatHeaderTitle(title, subtitle, false);
    }

    public static String formatHeaderTitle(String title, String subtitle, boolean bedrock) {
        if (bedrock) {
            return "  <gold><b>" + title + "</b></gold> <dark_gray>•</dark_gray> <white><b>" + subtitle + "</b></white>";
        }
        return "  <gradient:#f5af19:#e17055><bold>" + title + "</bold></gradient> <dark_gray>•</dark_gray> <color:#f5f6fa><b>" + subtitle + "</b></color>";
    }

    public static String formatItem(String label, String value) {
        return formatItem(label, value, false);
    }

    public static String formatItem(String label, String value, boolean bedrock) {
        String chevron = bedrock ? "<gold>»</gold>" : "<color:#ffa502>»</color>";
        return "  " + chevron + " <gray>" + label + ":</gray> " + value;
    }

    public static String formatAccountType(AccountType type) {
        if (type == null) {
            return "<gray><b>UNKNOWN</b></gray>";
        }
        return switch (type) {
            case OFFICIAL -> "<gold><b>OFFICIAL</b></gold>";
            case BEDROCK -> "<green><b>BEDROCK</b></green>";
            case CRACK -> "<yellow><b>CRACK</b></yellow>";
        };
    }

    public static String escapeMiniMessage(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        return input.replace("\\", "\\\\").replace("<", "\\<");
    }

    public static String formatSuccess(String message) {
        return formatSuccess(message, false);
    }

    public static String formatSuccess(String message, boolean bedrock) {
        if (bedrock) {
            return "<green>» <b>SUCCESS:</b></green> <white>" + message + "</white>";
        }
        return "<color:#2ed573>»</color> <color:#2ed573><b>SUCCESS:</b></color> <white>" + message + "</white>";
    }

    public static String formatError(String message) {
        return formatError(message, false);
    }

    public static String formatError(String message, boolean bedrock) {
        if (bedrock) {
            return "<red>» <b>ERROR:</b></red> <white>" + message + "</white>";
        }
        return "<color:#ff4757>»</color> <color:#ff4757><b>ERROR:</b></color> <white>" + message + "</white>";
    }

    public static String formatWarning(String message) {
        return formatWarning(message, false);
    }

    public static String formatWarning(String message, boolean bedrock) {
        if (bedrock) {
            return "<gold>» <b>WARNING:</b></gold> <white>" + message + "</white>";
        }
        return "<color:#ffa502>»</color> <color:#ffa502><b>WARNING:</b></color> <white>" + message + "</white>";
    }

    public static String formatInfo(String message) {
        return formatInfo(message, false);
    }

    public static String formatInfo(String message, boolean bedrock) {
        if (bedrock) {
            return "<aqua>» <b>INFO:</b></aqua> <white>" + message + "</white>";
        }
        return "<color:#00c6ff>»</color> <color:#00c6ff><b>INFO:</b></color> <white>" + message + "</white>";
    }

    public static void sendHeader(PlatformCommandSender sender, String title, String subtitle) {
        boolean bedrock = isBedrockSender(sender);
        sender.sendMiniMessage("");
        sender.sendMiniMessage(DIVIDER);
        sender.sendMiniMessage(formatHeaderTitle(title, subtitle, bedrock));
        sender.sendMiniMessage(DIVIDER);
    }

    public static void sendItem(PlatformCommandSender sender, String label, String value) {
        sender.sendMiniMessage(formatItem(label, value, isBedrockSender(sender)));
    }

    public static void sendRawLine(PlatformCommandSender sender, String line) {
        sender.sendMiniMessage("  " + line);
    }

    public static void sendFooter(PlatformCommandSender sender) {
        sender.sendMiniMessage(DIVIDER);
        sender.sendMiniMessage("");
    }

    public static void sendSuccess(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatSuccess(message, isBedrockSender(sender)));
    }

    public static void sendError(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatError(message, isBedrockSender(sender)));
    }

    public static void sendWarning(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatWarning(message, isBedrockSender(sender)));
    }

    public static void sendInfo(PlatformCommandSender sender, String message) {
        sender.sendMiniMessage(formatInfo(message, isBedrockSender(sender)));
    }
}

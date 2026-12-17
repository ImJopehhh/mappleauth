package net.mappleproject.mappleauth.util;

import java.util.Locale;
import java.util.Set;

/**
 * Identifies server/proxy command log lines that contain sensitive authentication credentials
 * (such as {@code /login}, {@code /l}, {@code /register}, {@code /reg}, {@code /changepassword},
 * or {@code /mauthadmin setpassword}) so platform log filters can suppress them from console and log files.
 */
public final class SensitiveCommandLogFilter {

    private static final String[] COMMAND_MARKERS = {
            "issued server command:",
            "executed command:",
            "executed command "
    };

    private static final Set<String> DIRECT_SENSITIVE_COMMANDS = Set.of(
            "login", "l",
            "register", "reg",
            "changepassword", "changepw",
            "resetpassword", "resetpw"
    );

    private static final Set<String> MEMBER_ROOT_COMMANDS = Set.of(
            "mauth", "mappleauth"
    );

    private static final Set<String> ADMIN_ROOT_COMMANDS = Set.of(
            "mauthadmin", "mappleauthadmin", "authadmin"
    );

    private SensitiveCommandLogFilter() {
    }

    public static boolean shouldSuppressLogMessage(String message) {
        if (message == null || message.isBlank()) {
            return false;
        }
        String lower = message.toLowerCase(Locale.ROOT);
        String commandPart = extractCommandAfterMarker(lower);
        if (commandPart == null || commandPart.isEmpty()) {
            return false;
        }

        String[] tokens = commandPart.split("\\s+");
        if (tokens.length == 0 || tokens[0].isEmpty()) {
            return false;
        }

        String root = stripLeadingSlashAndNamespace(tokens[0]);
        if (DIRECT_SENSITIVE_COMMANDS.contains(root)) {
            return true;
        }

        if (tokens.length >= 2) {
            String sub = tokens[1];
            if (MEMBER_ROOT_COMMANDS.contains(root) && DIRECT_SENSITIVE_COMMANDS.contains(sub)) {
                return true;
            }
            if (ADMIN_ROOT_COMMANDS.contains(root) && ("setpassword".equals(sub)
                    || ("password".equals(sub) && tokens.length >= 3 && "set".equals(tokens[2])))) {
                return true;
            }
        }
        return false;
    }

    private static String extractCommandAfterMarker(String lowerMessage) {
        for (String marker : COMMAND_MARKERS) {
            int idx = lowerMessage.indexOf(marker);
            if (idx >= 0) {
                return lowerMessage.substring(idx + marker.length()).trim();
            }
        }
        return null;
    }

    private static String stripLeadingSlashAndNamespace(String token) {
        String cmd = token.startsWith("/") ? token.substring(1) : token;
        int colonIdx = cmd.indexOf(':');
        if (colonIdx >= 0 && colonIdx + 1 < cmd.length()) {
            String namespace = cmd.substring(0, colonIdx);
            if ("mappleauth".equals(namespace)) {
                return cmd.substring(colonIdx + 1);
            }
        }
        return cmd;
    }
}

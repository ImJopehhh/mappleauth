package net.mappleproject.mappleauth.common.proxy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Shared proxy routing, kick-redirect containment, and Limbo command allowlist rules
 * used identically by Velocity and BungeeCord adapters.
 */
public final class ProxyRoutingPolicy {

    private static final Set<String> ALLOWED_LIMBO_COMMANDS = Set.of(
            "login", "l", "register", "reg", "mappleauth", "mauth", "help"
    );

    private ProxyRoutingPolicy() {
    }

    public static List<String> normalizeServers(List<String> rawServers) {
        if (rawServers == null || rawServers.isEmpty()) {
            return List.of();
        }
        Set<String> seen = new LinkedHashSet<>();
        for (String server : rawServers) {
            if (server == null) {
                continue;
            }
            String trimmed = server.trim().toLowerCase(Locale.ROOT);
            if (!trimmed.isEmpty()) {
                seen.add(trimmed);
            }
        }
        return List.copyOf(new ArrayList<>(seen));
    }

    public static boolean isAuthServer(String serverName, Collection<String> authServers) {
        if (serverName == null || serverName.isBlank() || authServers == null || authServers.isEmpty()) {
            return false;
        }
        String normalized = serverName.trim().toLowerCase(Locale.ROOT);
        for (String authServer : authServers) {
            if (authServer != null && normalized.equals(authServer.trim().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    public static boolean canConnectToServer(boolean unauthenticated, String targetServer, Collection<String> authServers) {
        if (!unauthenticated) {
            return targetServer != null && !targetServer.isBlank();
        }
        return isAuthServer(targetServer, authServers);
    }

    public static Optional<String> selectFallbackAuthServer(
            Collection<String> authServers,
            Predicate<String> isServerOnline,
            String excludedServer
    ) {
        if (authServers == null || authServers.isEmpty() || isServerOnline == null) {
            return Optional.empty();
        }
        String excludedNorm = excludedServer != null ? excludedServer.trim().toLowerCase(Locale.ROOT) : null;
        for (String candidate : authServers) {
            if (candidate == null || candidate.isBlank()) {
                continue;
            }
            String norm = candidate.trim().toLowerCase(Locale.ROOT);
            if (norm.equals(excludedNorm)) {
                continue;
            }
            if (isServerOnline.test(candidate.trim())) {
                return Optional.of(candidate.trim());
            }
        }
        return Optional.empty();
    }

    public static Optional<String> shouldRedirectPostAuth(String autoSendServer, String currentServer) {
        if (autoSendServer == null || autoSendServer.isBlank()) {
            return Optional.empty();
        }
        String target = autoSendServer.trim();
        if (currentServer != null && currentServer.trim().equalsIgnoreCase(target)) {
            return Optional.empty();
        }
        return Optional.of(target);
    }

    /**
     * Validates commands while the player is unauthenticated.
     * Supports both leading-slash lines (Bungee ChatEvent) and slashless command strings (Velocity CommandExecuteEvent).
     */
    public static boolean isAllowedLimboCommand(String rawCommandOrInput) {
        if (rawCommandOrInput == null || rawCommandOrInput.isBlank()) {
            return false;
        }
        String trimmed = rawCommandOrInput.trim();
        String firstToken = trimmed.split("\\s+")[0].toLowerCase(Locale.ROOT);
        if (firstToken.startsWith("/")) {
            firstToken = firstToken.substring(1);
        } else if (!looksLikeCommandInvocation(trimmed, firstToken)) {
            return false;
        }
        if (firstToken.isEmpty()) {
            return false;
        }

        int colonIdx = firstToken.indexOf(':');
        if (colonIdx >= 0) {
            String namespace = firstToken.substring(0, colonIdx);
            String cmd = firstToken.substring(colonIdx + 1);
            if ("minecraft".equals(namespace)) {
                return "help".equals(cmd);
            }
            if (!"mappleauth".equals(namespace)) {
                return false;
            }
            return ALLOWED_LIMBO_COMMANDS.contains(cmd);
        }
        return ALLOWED_LIMBO_COMMANDS.contains(firstToken);
    }

    private static boolean looksLikeCommandInvocation(String trimmed, String firstToken) {
        // Velocity CommandExecuteEvent passes command text without leading '/', where allowed roots
        // and namespaced commands can still appear. Plain non-command chat lines fail the allowlist below.
        return firstToken.contains(":") || ALLOWED_LIMBO_COMMANDS.contains(firstToken) || trimmed.indexOf(' ') >= 0;
    }
}

package net.mappleproject.mappleauth.common.proxy;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ProxyRoutingPolicyTest {

    private static final List<String> AUTH_SERVERS = List.of("auth", "lobby");

    @Test
    void normalizeServersTrimsLowercasesAndDropsDuplicates() {
        List<String> normalized = ProxyRoutingPolicy.normalizeServers(List.of(" Auth ", "LOBBY", "", "auth", "  "));
        assertEquals(List.of("auth", "lobby"), normalized);
    }

    @Test
    void unauthenticatedPlayersCanOnlyConnectToConfiguredAuthServers() {
        assertTrue(ProxyRoutingPolicy.canConnectToServer(true, "auth", AUTH_SERVERS));
        assertTrue(ProxyRoutingPolicy.canConnectToServer(true, "Lobby", AUTH_SERVERS));

        assertFalse(ProxyRoutingPolicy.canConnectToServer(true, "survival", AUTH_SERVERS));
        assertFalse(ProxyRoutingPolicy.canConnectToServer(true, "skyblock", AUTH_SERVERS));
        assertFalse(ProxyRoutingPolicy.canConnectToServer(true, null, AUTH_SERVERS));
        assertFalse(ProxyRoutingPolicy.canConnectToServer(true, "", AUTH_SERVERS));
    }

    @Test
    void authenticatedPlayersCanConnectToAnyNamedServer() {
        assertTrue(ProxyRoutingPolicy.canConnectToServer(false, "survival", AUTH_SERVERS));
        assertTrue(ProxyRoutingPolicy.canConnectToServer(false, "auth", AUTH_SERVERS));
    }

    @Test
    void selectFallbackAuthServerExcludesFailedServerAndOnlySelectsOnlineAuthServer() {
        Set<String> onlineServers = Set.of("lobby", "survival");

        Optional<String> fallback = ProxyRoutingPolicy.selectFallbackAuthServer(
                AUTH_SERVERS,
                onlineServers::contains,
                "auth"
        );
        assertEquals(Optional.of("lobby"), fallback);

        // Even though survival is online, it is not in auth-servers so it must never be returned
        Optional<String> noneWhenAuthDown = ProxyRoutingPolicy.selectFallbackAuthServer(
                AUTH_SERVERS,
                name -> "survival".equalsIgnoreCase(name),
                "auth"
        );
        assertTrue(noneWhenAuthDown.isEmpty());
    }

    @Test
    void shouldRedirectPostAuthOnlyWhenTargetNonBlankAndDifferentFromCurrent() {
        assertEquals(Optional.of("survival"), ProxyRoutingPolicy.shouldRedirectPostAuth("survival", "auth"));
        assertTrue(ProxyRoutingPolicy.shouldRedirectPostAuth("survival", "Survival").isEmpty());
        assertTrue(ProxyRoutingPolicy.shouldRedirectPostAuth("", "auth").isEmpty());
        assertTrue(ProxyRoutingPolicy.shouldRedirectPostAuth(null, "auth").isEmpty());
    }

    @Test
    void isAllowedLimboCommandHandlesSlashAndNoSlashAndBlocksBypassNamespaces() {
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/login secret123"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("login secret123"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/l secret123"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/register pw1234 pw1234"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("reg pw1234 pw1234"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/mauth login pw"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/mappleauth:login pw"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/help"));
        assertTrue(ProxyRoutingPolicy.isAllowedLimboCommand("/minecraft:help"));

        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("/server survival"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("server survival"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("send player survival"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("/velocity:plugins"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("bungee:server survival"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("/minecraft:me hello"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("hello chat"));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand("   "));
        assertFalse(ProxyRoutingPolicy.isAllowedLimboCommand(null));
    }
}

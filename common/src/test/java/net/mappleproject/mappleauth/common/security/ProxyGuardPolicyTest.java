package net.mappleproject.mappleauth.common.security;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ProxyGuardPolicyTest {

    @Test
    void matchesTrustedProxiesIncludingCidrsAndIpv4MappedIpv6() {
        ProxyGuardPolicy policy = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DISCONNECT,
                List.of("127.0.0.1", "::1", "10.20.0.0/16"),
                true,
                "Redirect"
        );

        assertTrue(policy.isTrustedProxy("127.0.0.1"));
        assertTrue(policy.isTrustedProxy("::ffff:127.0.0.1"));
        assertTrue(policy.isTrustedProxy("0:0:0:0:0:0:0:1"));
        assertTrue(policy.isTrustedProxy("10.20.5.42"));
        assertFalse(policy.isTrustedProxy("10.21.5.42"));
        assertFalse(policy.isTrustedProxy("203.0.113.50"));
        assertFalse(policy.isTrustedProxy(null));
    }

    @Test
    void parsesProxyGuardModesWithDisconnectDefault() {
        assertEquals(ProxyGuardPolicy.ProxyGuardMode.DISCONNECT, ProxyGuardPolicy.ProxyGuardMode.fromConfig(null));
        assertEquals(ProxyGuardPolicy.ProxyGuardMode.DISCONNECT, ProxyGuardPolicy.ProxyGuardMode.fromConfig("unknown"));
        assertEquals(ProxyGuardPolicy.ProxyGuardMode.DROP, ProxyGuardPolicy.ProxyGuardMode.fromConfig("drop"));
        assertEquals(ProxyGuardPolicy.ProxyGuardMode.DROP, ProxyGuardPolicy.ProxyGuardMode.fromConfig("DROP"));
    }

    @Test
    void validatesBungeeCordForwardingHandshakeFormat() {
        String uuid = UUID.randomUUID().toString();
        assertTrue(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net\u0000198.51.100.10\u0000" + uuid));
        assertTrue(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net\u0000198.51.100.10\u0000" + uuid.replace("-", "") + "\u0000[]"));

        assertFalse(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net"));
        assertFalse(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net\u0000198.51.100.10"));
        assertFalse(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net\u0000\u0000" + uuid));
        assertFalse(ProxyGuardPolicy.isValidBungeeHandshake("play.server.net\u0000198.51.100.10\u0000not-a-uuid"));
    }
}

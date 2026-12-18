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

    @Test
    void enforcesStatusPingModesAndDetectsForwardingRejectionMessages() {
        ProxyGuardPolicy blockAll = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DROP,
                List.of("127.0.0.1"),
                ProxyGuardPolicy.StatusPingMode.BLOCK_ALL,
                true,
                "Blocked"
        );
        assertTrue(blockAll.shouldBlockStatusPing("127.0.0.1"), "BLOCK_ALL must block even trusted localhost pings");
        assertTrue(blockAll.shouldBlockStatusPing("203.0.113.50"));

        ProxyGuardPolicy trustedOnly = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DISCONNECT,
                List.of("127.0.0.1"),
                ProxyGuardPolicy.StatusPingMode.TRUSTED_ONLY,
                true,
                "Blocked"
        );
        assertFalse(trustedOnly.shouldBlockStatusPing("127.0.0.1"));
        assertTrue(trustedOnly.shouldBlockStatusPing("203.0.113.50"));

        ProxyGuardPolicy allowAll = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DISCONNECT,
                List.of("127.0.0.1"),
                ProxyGuardPolicy.StatusPingMode.ALLOW_ALL,
                true,
                "Blocked"
        );
        assertFalse(allowAll.shouldBlockStatusPing("203.0.113.50"));

        assertTrue(ProxyGuardPolicy.isForwardingRejectionMessage("{\"text\":\"This server requires you to connect with Velocity.\"}"));
        assertTrue(ProxyGuardPolicy.isForwardingRejectionMessage("Unable to verify player details"));
        assertTrue(ProxyGuardPolicy.isForwardingRejectionMessage("If you wish to use IP forwarding, please enable it in your BungeeCord config as well!"));
        assertFalse(ProxyGuardPolicy.isForwardingRejectionMessage("Server is whitelisted!"));
    }

    @Test
    void respectsConfigurableLogTogglesForPingsAndConnections() {
        ProxyGuardPolicy defaultLogs = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DROP,
                List.of("127.0.0.1"),
                ProxyGuardPolicy.StatusPingMode.BLOCK_ALL,
                true,
                "Blocked"
        );
        assertFalse(defaultLogs.isLogBlockedPings(), "Ping logs should default to false to avoid periodic spam");
        assertTrue(defaultLogs.isLogBlockedConnections(), "Connection block logs should default to true");
        assertFalse(defaultLogs.shouldLog("STATUS_PING"));
        assertFalse(defaultLogs.shouldLog("LEGACY_PING"));
        assertTrue(defaultLogs.shouldLog("DIRECT_CONNECT"));
        assertTrue(defaultLogs.shouldLog("FORWARDING_REJECT"));

        ProxyGuardPolicy customLogs = new ProxyGuardPolicy(
                true,
                ProxyGuardPolicy.ProxyGuardMode.DROP,
                List.of("127.0.0.1"),
                ProxyGuardPolicy.StatusPingMode.BLOCK_ALL,
                true,
                true,
                false,
                "Blocked"
        );
        assertTrue(customLogs.shouldLog("STATUS_PING"));
        assertTrue(customLogs.shouldLog("LEGACY_PING"));
        assertFalse(customLogs.shouldLog("DIRECT_CONNECT"));
        assertFalse(customLogs.shouldLog("TCP"));
    }
}

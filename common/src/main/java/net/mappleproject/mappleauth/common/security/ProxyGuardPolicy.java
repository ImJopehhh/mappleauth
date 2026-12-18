package net.mappleproject.mappleauth.common.security;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Network security policy for ProxyGuard anti-direct-connect protection on Paper backends.
 */
public final class ProxyGuardPolicy {

    public enum ProxyGuardMode {
        DISCONNECT,
        DROP;

        public static ProxyGuardMode fromConfig(String raw) {
            if (raw != null && "drop".equalsIgnoreCase(raw.trim())) {
                return DROP;
            }
            return DISCONNECT;
        }
    }

    public enum StatusPingMode {
        BLOCK_ALL,
        TRUSTED_ONLY,
        ALLOW_ALL;

        public static StatusPingMode fromConfig(String raw, boolean legacyProtectStatusPing) {
            if (raw == null || raw.isBlank()) {
                return legacyProtectStatusPing ? BLOCK_ALL : ALLOW_ALL;
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "BLOCK_ALL", "BLOCK", "NONE" -> BLOCK_ALL;
                case "TRUSTED_ONLY", "TRUSTED" -> TRUSTED_ONLY;
                case "ALLOW_ALL", "ALLOW", "OFF", "DISABLED" -> ALLOW_ALL;
                default -> legacyProtectStatusPing ? BLOCK_ALL : ALLOW_ALL;
            };
        }
    }

    private record CidrRule(byte[] networkBytes, int prefixLength) {
        boolean matches(byte[] addrBytes) {
            if (addrBytes == null || addrBytes.length != networkBytes.length) {
                return false;
            }
            if (prefixLength == 0) {
                return true;
            }
            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (addrBytes[i] != networkBytes[i]) {
                    return false;
                }
            }
            if (remainingBits > 0) {
                int mask = (0xFF << (8 - remainingBits)) & 0xFF;
                return (addrBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
            }
            return true;
        }
    }

    public static final String DEFAULT_DISCONNECT_MESSAGE =
            "<gradient:#f5af19:#e17055><b>MappleAuth ProxyGuard</b></gradient><newline><newline>"
                    + "<red>Direct connections to this backend server are not permitted.</red><newline>"
                    + "<white>Please join through the main server proxy.</white>";

    private final boolean enabled;
    private final ProxyGuardMode mode;
    private final StatusPingMode statusPingMode;
    private final boolean enforceForwardingOnTrusted;
    private final boolean logBlockedPings;
    private final boolean logBlockedConnections;
    private final String disconnectMessage;
    private final List<CidrRule> trustedRules;

    public ProxyGuardPolicy(
            boolean enabled,
            ProxyGuardMode mode,
            List<String> trustedProxies,
            boolean protectStatusPing,
            String disconnectMessage
    ) {
        this(
                enabled,
                mode,
                trustedProxies,
                protectStatusPing ? StatusPingMode.BLOCK_ALL : StatusPingMode.ALLOW_ALL,
                true,
                false,
                true,
                disconnectMessage
        );
    }

    public ProxyGuardPolicy(
            boolean enabled,
            ProxyGuardMode mode,
            List<String> trustedProxies,
            StatusPingMode statusPingMode,
            boolean enforceForwardingOnTrusted,
            String disconnectMessage
    ) {
        this(
                enabled,
                mode,
                trustedProxies,
                statusPingMode,
                enforceForwardingOnTrusted,
                false,
                true,
                disconnectMessage
        );
    }

    public ProxyGuardPolicy(
            boolean enabled,
            ProxyGuardMode mode,
            List<String> trustedProxies,
            StatusPingMode statusPingMode,
            boolean enforceForwardingOnTrusted,
            boolean logBlockedPings,
            boolean logBlockedConnections,
            String disconnectMessage
    ) {
        this.enabled = enabled;
        this.mode = mode != null ? mode : ProxyGuardMode.DISCONNECT;
        this.statusPingMode = statusPingMode != null ? statusPingMode : StatusPingMode.BLOCK_ALL;
        this.enforceForwardingOnTrusted = enforceForwardingOnTrusted;
        this.logBlockedPings = logBlockedPings;
        this.logBlockedConnections = logBlockedConnections;
        this.disconnectMessage = (disconnectMessage == null || disconnectMessage.isBlank())
                ? DEFAULT_DISCONNECT_MESSAGE
                : disconnectMessage;

        List<CidrRule> parsed = new ArrayList<>();
        if (trustedProxies != null) {
            for (String entry : trustedProxies) {
                CidrRule rule = parseCidr(entry);
                if (rule != null) {
                    parsed.add(rule);
                }
            }
        }
        this.trustedRules = List.copyOf(parsed);
    }

    public boolean isEnabled() {
        return enabled;
    }

    public ProxyGuardMode getMode() {
        return mode;
    }

    public StatusPingMode getStatusPingMode() {
        return statusPingMode;
    }

    public boolean isProtectStatusPing() {
        return statusPingMode != StatusPingMode.ALLOW_ALL;
    }

    public boolean isEnforceForwardingOnTrusted() {
        return enforceForwardingOnTrusted;
    }

    public boolean isLogBlockedPings() {
        return logBlockedPings;
    }

    public boolean isLogBlockedConnections() {
        return logBlockedConnections;
    }

    public boolean shouldLog(String label) {
        if ("STATUS_PING".equalsIgnoreCase(label) || "LEGACY_PING".equalsIgnoreCase(label)) {
            return logBlockedPings;
        }
        return logBlockedConnections;
    }

    public boolean shouldBlockStatusPing(String remoteIp) {
        if (!enabled) {
            return false;
        }
        return switch (statusPingMode) {
            case BLOCK_ALL -> true;
            case TRUSTED_ONLY -> !isTrustedProxy(remoteIp);
            case ALLOW_ALL -> false;
        };
    }

    public static boolean isForwardingRejectionMessage(String text) {
        if (text == null || text.isBlank()) {
            return false;
        }
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("requires you to connect with velocity")
                || lower.contains("unable to verify player details")
                || lower.contains("if you wish to use ip forwarding");
    }

    public String getDisconnectMessage() {
        return disconnectMessage;
    }

    public boolean hasTrustedRules() {
        return !trustedRules.isEmpty();
    }

    public boolean isTrustedProxy(String rawIp) {
        if (rawIp == null || rawIp.isBlank() || trustedRules.isEmpty()) {
            return false;
        }
        byte[] normalized = normalizeAddressBytes(rawIp);
        if (normalized == null) {
            return false;
        }
        for (CidrRule rule : trustedRules) {
            if (rule.matches(normalized)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Verifies BungeeCord legacy forwarding handshake format ({@code host\0ip\0uuid[\0properties]}).
     * Complements BungeeGuard without duplicating token configuration.
     */
    public static boolean isValidBungeeHandshake(String rawServerAddress) {
        if (rawServerAddress == null || rawServerAddress.isEmpty()) {
            return false;
        }
        String[] parts = rawServerAddress.split("\0", -1);
        if (parts.length < 3) {
            return false;
        }
        if (parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
            return false;
        }
        return isValidUuidToken(parts[2]);
    }

    private static boolean isValidUuidToken(String rawUuid) {
        String trimmed = rawUuid.trim();
        if (trimmed.length() == 32 && trimmed.matches("^[0-9a-fA-F]{32}$")) {
            return true;
        }
        try {
            UUID.fromString(trimmed);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static CidrRule parseCidr(String rawEntry) {
        if (rawEntry == null || rawEntry.isBlank()) {
            return null;
        }
        String trimmed = rawEntry.trim();
        int slashIdx = trimmed.indexOf('/');
        String ipPart = slashIdx >= 0 ? trimmed.substring(0, slashIdx).trim() : trimmed;
        byte[] addrBytes = normalizeAddressBytes(ipPart);
        if (addrBytes == null) {
            return null;
        }
        int maxPrefix = addrBytes.length * 8;
        int prefixLength = maxPrefix;
        if (slashIdx >= 0) {
            try {
                prefixLength = Integer.parseInt(trimmed.substring(slashIdx + 1).trim());
            } catch (NumberFormatException e) {
                return null;
            }
            if (prefixLength < 0 || prefixLength > maxPrefix) {
                return null;
            }
        }
        return new CidrRule(addrBytes, prefixLength);
    }

    private static byte[] normalizeAddressBytes(String rawIp) {
        String clean = rawIp.trim();
        if (clean.startsWith("/")) {
            clean = clean.substring(1);
        }
        int zoneIdx = clean.indexOf('%');
        if (zoneIdx >= 0) {
            clean = clean.substring(0, zoneIdx);
        }
        if (clean.startsWith("[") && clean.endsWith("]") && clean.length() > 2) {
            clean = clean.substring(1, clean.length() - 1);
        }
        // Only strip IPv4 :port suffix (not IPv6 colons)
        if (clean.indexOf(':') >= 0 && clean.indexOf(':') == clean.lastIndexOf(':') && clean.contains(".")) {
            clean = clean.substring(0, clean.indexOf(':'));
        }
        try {
            InetAddress inet = InetAddress.getByName(clean);
            byte[] bytes = inet.getAddress();
            // Convert IPv4-mapped IPv6 (::ffff:127.0.0.1) into 4-byte IPv4 for uniform CIDR matching
            if (bytes.length == 16 && isIpv4Mapped(bytes)) {
                byte[] ipv4 = new byte[4];
                System.arraycopy(bytes, 12, ipv4, 0, 4);
                return ipv4;
            }
            // Strip leading-byte canonicalization quirk only for positive comparison
            return new BigInteger(1, bytes).bitLength() >= 0 ? bytes : bytes;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean isIpv4Mapped(byte[] addr) {
        for (int i = 0; i < 10; i++) {
            if (addr[i] != 0) {
                return false;
            }
        }
        return addr[10] == (byte) 0xFF && addr[11] == (byte) 0xFF;
    }
}

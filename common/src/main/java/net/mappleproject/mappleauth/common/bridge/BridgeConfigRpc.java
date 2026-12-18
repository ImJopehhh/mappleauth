package net.mappleproject.mappleauth.common.bridge;

import java.util.UUID;

/**
 * Signed {@code mappleauth:bridge} Configuration Phase RPC payloads exchanged between
 * Paper Auth-Lobby backends and the Proxy (Velocity / BungeeCord).
 */
public final class BridgeConfigRpc {

    private BridgeConfigRpc() {
    }

    public enum AuthStatus {
        SUCCESS,
        RETRY,
        RESET_OK,
        LOCKED,
        DISCONNECT
    }

    public record ConfigStateRequest(
            UUID requestId,
            UUID playerUuid,
            String username,
            String realIp
    ) {
    }

    public record ConfigStateResponse(
            UUID requestId,
            UUID playerUuid,
            boolean authenticated,
            boolean registered,
            boolean requireTos,
            String uiMode,
            long dialogTimeoutSeconds,
            int maxPendingGlobal,
            int maxPendingPerIp,
            long lockedRemainingSeconds,
            String lockHeadline
    ) {
    }

    public record ConfigAuthSubmit(
            UUID requestId,
            UUID playerUuid,
            String username,
            String realIp,
            String action,
            String secretInput1,
            String secretInput2,
            String secretInput3,
            boolean flag
    ) {
    }

    public record ConfigAuthResult(
            UUID requestId,
            UUID playerUuid,
            AuthStatus status,
            String action,
            String feedbackMessage,
            long lockedSeconds
    ) {
    }
}

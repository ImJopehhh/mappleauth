package net.mappleproject.mappleauth.dialog;

import io.papermc.paper.connection.PlayerConfigurationConnection;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.bridge.BridgeConfigRpc;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;
import net.mappleproject.mappleauth.paper.bridge.PaperBridgeListener;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Auth-Lobby Proxy-Bridge backend for {@link PreJoinDialogAuthListener}.
 * Keeps all passwords, BCrypt hashing, lockouts, and database mutations exclusively on the Proxy.
 */
public class ProxyBridgePreJoinAuthBackend implements PreJoinAuthBackend {

    private static final long MIN_SUBMIT_TIMEOUT_MS = 8_000L;

    private final MappleAuth plugin;
    private final PaperBridgeListener bridge;
    private final PlayerConfigurationConnection conn;
    private final long stateTimeoutMs;
    private final long submitTimeoutMs;

    public ProxyBridgePreJoinAuthBackend(
            MappleAuth plugin,
            PaperBridgeListener bridge,
            PlayerConfigurationConnection conn
    ) {
        this.plugin = plugin;
        this.bridge = bridge;
        this.conn = conn;
        long configuredMs = Math.max(500L, plugin.getConfig().getLong("proxy.auth-lobby.config-rpc-timeout-ms", 2_500L));
        this.stateTimeoutMs = configuredMs;
        this.submitTimeoutMs = Math.max(configuredMs, MIN_SUBMIT_TIMEOUT_MS);
    }

    @Override
    public CompletableFuture<SessionConfig> loadConfigState(UUID uuid, String username, String ip, boolean flaggedOfficialHint) {
        if (bridge == null || conn == null || !conn.isConnected()) {
            return CompletableFuture.completedFuture(ineligible());
        }
        return bridge.requestConfigState(conn, uuid, username, ip, stateTimeoutMs).thenApply(resp -> {
            if (resp == null || resp.authenticated() || "LIMBO".equalsIgnoreCase(resp.uiMode())) {
                return ineligible();
            }
            return new SessionConfig(
                    true,
                    resp.registered(),
                    resp.requireTos(),
                    resp.uiMode(),
                    resp.dialogTimeoutSeconds(),
                    resp.maxPendingGlobal(),
                    resp.maxPendingPerIp(),
                    resp.lockedRemainingSeconds(),
                    resp.lockHeadline()
            );
        }).exceptionally(ex -> {
            plugin.getLogger().warning("[PreJoinDialog] Proxy Config RPC failed/timed out for " + username
                    + " (" + ex.getMessage() + "). Falling back to Play-phase chat login in Limbo.");
            return ineligible();
        });
    }

    @Override
    public CompletableFuture<SubmitOutcome> register(
            UUID uuid,
            String username,
            String ip,
            String password,
            String confirmPassword,
            boolean tosAgreed,
            boolean requireTos
    ) {
        return submitRpc(uuid, username, ip, "REGISTER", password, confirmPassword, null, tosAgreed, AuthAction.REGISTER);
    }

    @Override
    public CompletableFuture<SubmitOutcome> login(UUID uuid, String username, String ip, String password) {
        return submitRpc(uuid, username, ip, "LOGIN", password, null, null, false, AuthAction.LOGIN);
    }

    @Override
    public CompletableFuture<SubmitOutcome> resetPassword(
            UUID uuid,
            String username,
            String ip,
            String rawCode,
            String newPassword,
            String repeatPassword
    ) {
        return submitRpc(uuid, username, ip, "RESET_PASSWORD", rawCode, newPassword, repeatPassword, false, null);
    }

    @Override
    public CompletableFuture<Void> notifyDisconnect(UUID uuid, String username, String ip) {
        if (bridge == null || conn == null || !conn.isConnected()) {
            return CompletableFuture.completedFuture(null);
        }
        return bridge.submitConfigAuth(conn, uuid, username, ip, "DISCONNECT", null, null, null, false, 600L)
                .handle((r, err) -> null);
    }

    private CompletableFuture<SubmitOutcome> submitRpc(
            UUID uuid,
            String username,
            String ip,
            String action,
            String s1,
            String s2,
            String s3,
            boolean flag,
            AuthAction ticketAction
    ) {
        if (bridge == null || conn == null || !conn.isConnected()) {
            return CompletableFuture.completedFuture(SubmitOutcome.fallbackToLimbo());
        }
        return bridge.submitConfigAuth(conn, uuid, username, ip, action, s1, s2, s3, flag, submitTimeoutMs)
                .thenApply(res -> mapRpcResult(res, ticketAction))
                .exceptionally(ex -> {
                    plugin.getLogger().warning("[PreJoinDialog] Proxy Config Submit RPC failed for " + username
                            + " action=" + action + ": " + ex.getMessage() + ". Falling back to Limbo.");
                    return SubmitOutcome.fallbackToLimbo();
                });
    }

    private SubmitOutcome mapRpcResult(BridgeConfigRpc.ConfigAuthResult res, AuthAction ticketAction) {
        if (res == null) {
            return SubmitOutcome.fallbackToLimbo();
        }
        return switch (res.status()) {
            case SUCCESS -> SubmitOutcome.authenticated(ticketAction);
            case RETRY -> SubmitOutcome.retry(res.feedbackMessage());
            case RESET_OK -> SubmitOutcome.resetOk(res.feedbackMessage());
            case LOCKED -> SubmitOutcome.locked(res.feedbackMessage(), res.lockedSeconds());
            case DISCONNECT -> SubmitOutcome.disconnect(res.feedbackMessage());
        };
    }

    private static SessionConfig ineligible() {
        return new SessionConfig(false, false, false, "LIMBO", 120L, 60, 2, 0L, "");
    }
}

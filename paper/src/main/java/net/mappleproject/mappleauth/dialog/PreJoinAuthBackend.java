package net.mappleproject.mappleauth.dialog;

import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Abstraction over Configuration Phase pre-join authentication storage and validation,
 * shared cleanly by Paper Standalone and Auth-Lobby Proxy Bridge modes.
 */
public interface PreJoinAuthBackend {

    record SessionConfig(
            boolean eligible,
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

    enum SubmitStatus {
        AUTHENTICATED,
        RETRY,
        RESET_OK,
        LOCKED,
        DISCONNECT,
        FALLBACK_TO_LIMBO
    }

    record SubmitOutcome(
            SubmitStatus status,
            String message,
            long lockedSeconds,
            AuthAction ticketAction
    ) {
        public SubmitOutcome(SubmitStatus status, String message, long lockedSeconds) {
            this(status, message, lockedSeconds, null);
        }

        public static SubmitOutcome authenticated(AuthAction action) {
            return new SubmitOutcome(SubmitStatus.AUTHENTICATED, "", 0L, action);
        }

        public static SubmitOutcome retry(String message) {
            return new SubmitOutcome(SubmitStatus.RETRY, message != null ? message : "", 0L, null);
        }

        public static SubmitOutcome resetOk(String message) {
            return new SubmitOutcome(SubmitStatus.RESET_OK, message != null ? message : "", 0L, null);
        }

        public static SubmitOutcome locked(String message, long lockedSeconds) {
            return new SubmitOutcome(SubmitStatus.LOCKED, message != null ? message : "", lockedSeconds, null);
        }

        public static SubmitOutcome disconnect(String message) {
            return new SubmitOutcome(SubmitStatus.DISCONNECT, message != null ? message : "", 0L, null);
        }

        public static SubmitOutcome fallbackToLimbo() {
            return new SubmitOutcome(SubmitStatus.FALLBACK_TO_LIMBO, "", 0L, null);
        }
    }

    CompletableFuture<SessionConfig> loadConfigState(UUID uuid, String username, String ip, boolean flaggedOfficialHint);

    CompletableFuture<SubmitOutcome> register(
            UUID uuid,
            String username,
            String ip,
            String password,
            String confirmPassword,
            boolean tosAgreed,
            boolean requireTos
    );

    CompletableFuture<SubmitOutcome> login(UUID uuid, String username, String ip, String password);

    CompletableFuture<SubmitOutcome> resetPassword(
            UUID uuid,
            String username,
            String ip,
            String rawCode,
            String newPassword,
            String repeatPassword
    );

    default CompletableFuture<Void> notifyDisconnect(UUID uuid, String username, String ip) {
        return CompletableFuture.completedFuture(null);
    }
}

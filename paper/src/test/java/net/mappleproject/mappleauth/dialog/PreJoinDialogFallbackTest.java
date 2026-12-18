package net.mappleproject.mappleauth.dialog;

import net.kyori.adventure.text.Component;
import net.mappleproject.mappleauth.dialog.PreJoinAuthBackend.SessionConfig;
import net.mappleproject.mappleauth.dialog.PreJoinAuthBackend.SubmitOutcome;
import net.mappleproject.mappleauth.dialog.PreJoinAuthBackend.SubmitStatus;
import net.mappleproject.mappleauth.dialog.PreJoinAuthTicketStore.AuthAction;
import net.mappleproject.mappleauth.protocol.PendingConfigLimiter;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinDialogFallbackTest {

    private static final UUID TEST_UUID = UUID.nameUUIDFromBytes("OfflinePlayer:FallbackTest".getBytes(StandardCharsets.UTF_8));
    private static final String TEST_NAME = "FallbackTest";
    private static final String TEST_IP = "127.0.0.1";

    private static final class RecordingDriver implements PreJoinDialogAuthListener.DialogUiDriver {
        final List<String> shownScreens = new ArrayList<>();
        final List<Component> disconnectedReasons = new ArrayList<>();
        final AtomicInteger closedCount = new AtomicInteger();
        boolean connected = true;
        boolean throwOnRegister;
        boolean throwOnLogin;
        int loginThrowsAfterAttempt = -1;
        Consumer<String> lastLoginSubmit;
        PreJoinDialogAuthListener.RegisterSubmit lastRegisterSubmit;
        Runnable lastDisconnectAction;

        @Override
        public boolean isConnected() {
            return connected;
        }

        @Override
        public void showRegisterDialog(
                String username,
                boolean requireTos,
                String errorMessage,
                PreJoinDialogAuthListener.RegisterSubmit onSubmit,
                Runnable onDisconnect
        ) {
            if (throwOnRegister) {
                throw new IllegalStateException("Simulated register dialog display failure");
            }
            shownScreens.add("REGISTER:" + (errorMessage != null ? errorMessage : ""));
            this.lastRegisterSubmit = onSubmit;
            this.lastDisconnectAction = onDisconnect;
        }

        @Override
        public void showLoginDialog(
                String username,
                String feedbackMessage,
                boolean feedbackIsError,
                Consumer<String> onSubmit,
                Runnable onForgotPassword,
                Runnable onDisconnect
        ) {
            if (throwOnLogin || (loginThrowsAfterAttempt >= 0 && shownScreens.size() >= loginThrowsAfterAttempt)) {
                throw new IllegalStateException("Simulated login dialog display failure");
            }
            shownScreens.add("LOGIN:" + (feedbackMessage != null ? feedbackMessage : ""));
            this.lastLoginSubmit = onSubmit;
            this.lastDisconnectAction = onDisconnect;
        }

        @Override
        public void showForgotPasswordDialog(
                String username,
                String errorMessage,
                PreJoinDialogAuthListener.ForgotPasswordSubmit onSubmit,
                Runnable onBack,
                Runnable onDisconnect
        ) {
            shownScreens.add("FORGOT");
            this.lastDisconnectAction = onDisconnect;
        }

        @Override
        public void closeDialog() {
            closedCount.incrementAndGet();
        }

        @Override
        public void disconnect(Component reason) {
            connected = false;
            disconnectedReasons.add(reason);
        }
    }

    @Test
    void initialDialogRenderFailureFallsBackToLimboWithoutTicketOrDisconnect() {
        PreJoinAuthTicketStore ticketStore = new PreJoinAuthTicketStore();
        RecordingDriver driver = new RecordingDriver();
        driver.throwOnLogin = true;

        SessionConfig cfg = new SessionConfig(true, true, false, "AUTO", 15, 60, 2, 0L, "");
        PreJoinAuthBackend backend = new StubBackend(cfg, SubmitOutcome.authenticated(AuthAction.LOGIN));

        PreJoinDialogAuthListener.FlowOutcome outcome = PreJoinDialogAuthListener.executeDialogSession(
                Logger.getLogger("FallbackTest"),
                ticketStore,
                new PendingConfigLimiter(60, 2, 0L),
                backend,
                driver,
                TEST_UUID,
                TEST_NAME,
                TEST_IP,
                cfg,
                5_000L
        );

        assertEquals(PreJoinDialogAuthListener.FlowOutcome.FALLBACK_TO_LIMBO, outcome);
        assertTrue(driver.disconnectedReasons.isEmpty(), "Fail-safe must let cracked player enter Play-phase Limbo without kicking");
        assertTrue(ticketStore.consume(TEST_UUID, TEST_IP).isEmpty(), "Fail-safe must NEVER issue an auth bypass ticket");
    }

    @Test
    void proxyRpcFallbackReturnsLimboWithoutIssuingTicket() {
        PreJoinAuthTicketStore ticketStore = new PreJoinAuthTicketStore();
        RecordingDriver driver = new RecordingDriver();
        SessionConfig ineligible = new SessionConfig(false, true, false, "LIMBO", 120, 60, 2, 0L, "");

        PreJoinDialogAuthListener.FlowOutcome outcome = PreJoinDialogAuthListener.executeDialogSession(
                Logger.getLogger("FallbackTest"),
                ticketStore,
                new PendingConfigLimiter(60, 2, 0L),
                new StubBackend(ineligible, SubmitOutcome.fallbackToLimbo()),
                driver,
                TEST_UUID,
                TEST_NAME,
                TEST_IP,
                ineligible,
                5_000L
        );

        assertEquals(PreJoinDialogAuthListener.FlowOutcome.FALLBACK_TO_LIMBO, outcome);
        assertTrue(driver.shownScreens.isEmpty());
        assertTrue(driver.disconnectedReasons.isEmpty());
        assertTrue(ticketStore.consume(TEST_UUID, TEST_IP).isEmpty());
    }

    @Test
    void midDialogFallbackOrRenderFailureNeverBypassesAuth() {
        PreJoinAuthTicketStore ticketStore = new PreJoinAuthTicketStore();
        RecordingDriver driver = new RecordingDriver();
        driver.loginThrowsAfterAttempt = 1; // Initial login shows, retry dialog throws

        SessionConfig cfg = new SessionConfig(true, true, false, "AUTO", 15, 60, 2, 0L, "");
        PreJoinAuthBackend backend = new StubBackend(cfg, new SubmitOutcome(SubmitStatus.RETRY, "Incorrect password!", 0L));

        CompletableFuture<PreJoinDialogAuthListener.FlowOutcome> runFuture = CompletableFuture.supplyAsync(() ->
                PreJoinDialogAuthListener.executeDialogSession(
                        Logger.getLogger("FallbackTest"),
                        ticketStore,
                        new PendingConfigLimiter(60, 2, 0L),
                        backend,
                        driver,
                        TEST_UUID,
                        TEST_NAME,
                        TEST_IP,
                        cfg,
                        5_000L
                )
        );

        long deadline = System.currentTimeMillis() + 2000L;
        while (driver.lastLoginSubmit == null && System.currentTimeMillis() < deadline) {
            Thread.onSpinWait();
        }
        assertNotNull(driver.lastLoginSubmit);
        driver.lastLoginSubmit.accept("wrong");

        PreJoinDialogAuthListener.FlowOutcome outcome = runFuture.join();
        assertEquals(PreJoinDialogAuthListener.FlowOutcome.FALLBACK_TO_LIMBO, outcome);
        assertTrue(driver.disconnectedReasons.isEmpty());
        assertTrue(ticketStore.consume(TEST_UUID, TEST_IP).isEmpty());
    }

    @Test
    void authenticatedLoginIssuesTicketAndClosesDialogWithoutDisconnect() {
        PreJoinAuthTicketStore ticketStore = new PreJoinAuthTicketStore();
        RecordingDriver driver = new RecordingDriver();
        SessionConfig cfg = new SessionConfig(true, true, false, "AUTO", 15, 60, 2, 0L, "");
        PreJoinAuthBackend backend = new StubBackend(cfg, SubmitOutcome.authenticated(AuthAction.LOGIN));

        CompletableFuture<PreJoinDialogAuthListener.FlowOutcome> runFuture = CompletableFuture.supplyAsync(() ->
                PreJoinDialogAuthListener.executeDialogSession(
                        Logger.getLogger("FallbackTest"),
                        ticketStore,
                        new PendingConfigLimiter(60, 2, 0L),
                        backend,
                        driver,
                        TEST_UUID,
                        TEST_NAME,
                        TEST_IP,
                        cfg,
                        5_000L
                )
        );

        long deadline = System.currentTimeMillis() + 2000L;
        while (driver.lastLoginSubmit == null && System.currentTimeMillis() < deadline) {
            Thread.onSpinWait();
        }
        assertNotNull(driver.lastLoginSubmit);
        driver.lastLoginSubmit.accept("ValidPass123");

        PreJoinDialogAuthListener.FlowOutcome outcome = runFuture.join();
        assertEquals(PreJoinDialogAuthListener.FlowOutcome.AUTHENTICATED, outcome);
        assertEquals(Optional.of(AuthAction.LOGIN), ticketStore.consume(TEST_UUID, TEST_IP));
        assertTrue(driver.closedCount.get() >= 1);
        assertTrue(driver.disconnectedReasons.isEmpty());
    }

    @Test
    void lockedOutcomeDisconnectsPlayerAndIssuesNoTicket() {
        PreJoinAuthTicketStore ticketStore = new PreJoinAuthTicketStore();
        RecordingDriver driver = new RecordingDriver();
        SessionConfig cfg = new SessionConfig(true, true, false, "AUTO", 15, 60, 2, 0L, "");
        PreJoinAuthBackend backend = new StubBackend(cfg, new SubmitOutcome(SubmitStatus.LOCKED, "Too many incorrect password attempts.", 30L));

        CompletableFuture<PreJoinDialogAuthListener.FlowOutcome> runFuture = CompletableFuture.supplyAsync(() ->
                PreJoinDialogAuthListener.executeDialogSession(
                        Logger.getLogger("FallbackTest"),
                        ticketStore,
                        new PendingConfigLimiter(60, 2, 0L),
                        backend,
                        driver,
                        TEST_UUID,
                        TEST_NAME,
                        TEST_IP,
                        cfg,
                        5_000L
                )
        );

        long deadline = System.currentTimeMillis() + 2000L;
        while (driver.lastLoginSubmit == null && System.currentTimeMillis() < deadline) {
            Thread.onSpinWait();
        }
        driver.lastLoginSubmit.accept("BadPass");

        PreJoinDialogAuthListener.FlowOutcome outcome = runFuture.join();
        assertEquals(PreJoinDialogAuthListener.FlowOutcome.LOCKED, outcome);
        assertEquals(1, driver.disconnectedReasons.size());
        assertTrue(ticketStore.consume(TEST_UUID, TEST_IP).isEmpty());
    }

    @Test
    void configurePauseHoldTrackerBlocksPausingWhileAnySessionActiveAndRestoresOnLastRelease() {
        List<Boolean> allowPausingCalls = new ArrayList<>();
        PreJoinDialogAuthListener.ConfigurePauseHoldTracker tracker =
                new PreJoinDialogAuthListener.ConfigurePauseHoldTracker(allowPausingCalls::add);

        UUID u1 = UUID.randomUUID();
        UUID u2 = UUID.randomUUID();

        tracker.acquire(u1);
        assertTrue(tracker.isPausingBlocked());
        assertEquals(List.of(Boolean.FALSE), allowPausingCalls);

        // Second concurrent config dialog must not spam allowPausing(false)
        tracker.acquire(u2);
        assertEquals(1, allowPausingCalls.size());

        // Releasing first session while second is still in dialog keeps pausing blocked
        tracker.release(u1);
        assertTrue(tracker.isPausingBlocked());
        assertEquals(1, allowPausingCalls.size());

        // Releasing last session restores pausing
        tracker.release(u2);
        assertFalse(tracker.isPausingBlocked());
        assertEquals(List.of(Boolean.FALSE, Boolean.TRUE), allowPausingCalls);

        // Redundant release / clearAll must be idempotent
        tracker.release(u2);
        tracker.clearAll();
        assertEquals(2, allowPausingCalls.size());
    }

    private record StubBackend(SessionConfig cfg, SubmitOutcome submitOutcome) implements PreJoinAuthBackend {
        @Override
        public CompletableFuture<SessionConfig> loadConfigState(UUID uuid, String username, String ip, boolean flaggedOfficialHint) {
            return CompletableFuture.completedFuture(cfg);
        }

        @Override
        public CompletableFuture<SubmitOutcome> register(UUID uuid, String username, String ip, String password, String confirm, boolean tosAgreed, boolean requireTos) {
            return CompletableFuture.completedFuture(submitOutcome);
        }

        @Override
        public CompletableFuture<SubmitOutcome> login(UUID uuid, String username, String ip, String password) {
            return CompletableFuture.completedFuture(submitOutcome);
        }

        @Override
        public CompletableFuture<SubmitOutcome> resetPassword(UUID uuid, String username, String ip, String code, String newPassword, String repeatPassword) {
            return CompletableFuture.completedFuture(submitOutcome);
        }
    }
}

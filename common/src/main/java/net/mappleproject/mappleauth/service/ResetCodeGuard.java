package net.mappleproject.mappleauth.service;

import java.util.function.LongSupplier;

/**
 * Per-username brute-force guard for {@code /resetpassword} with a 5-attempt kick threshold and
 * progressive lockdown escalation ({@code 15s -> 20s -> 30s -> 1m -> 5m -> 10m} max).
 */
public class ResetCodeGuard extends UsernameLockoutGuard {

    public static final int MAX_ATTEMPTS_PER_CYCLE = DEFAULT_MAX_ATTEMPTS;

    public ResetCodeGuard() {
        super();
    }

    public ResetCodeGuard(LongSupplier clock) {
        super(clock);
    }
}

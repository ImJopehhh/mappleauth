package net.mappleproject.mappleauth.paper.metrics;

import net.mappleproject.mappleauth.model.AccountType;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Pure, testable provider for Paper backend bStats custom charts with 5-minute TTL caching
 * on database account aggregates so SQLite/MySQL is never hammered by metrics timers.
 */
public class BackendMetricsProvider {

    public static final long DEFAULT_CACHE_TTL_MILLIS = 300_000L;

    private record AccountSnapshot(int totalCount, Map<String, Integer> byType, long capturedAtMillis) {
        static final AccountSnapshot EMPTY = new AccountSnapshot(0, Map.of(), Long.MIN_VALUE);
    }

    private final BooleanSupplier proxyBridgeModeSupplier;
    private final BooleanSupplier proxyGuardOnlyModeSupplier;
    private final BooleanSupplier databaseLockdownSupplier;
    private final Supplier<String> databaseTypeSupplier;
    private final Supplier<String> proxyGuardModeSupplier;
    private final BooleanSupplier floodgateAvailableSupplier;
    private final Supplier<String> sjbModeSupplier;
    private final Supplier<Map<AccountType, Integer>> accountCountsSupplier;
    private final LongSupplier clockMillis;
    private final long cacheTtlMillis;

    private final Object cacheLock = new Object();
    private volatile AccountSnapshot cachedSnapshot = AccountSnapshot.EMPTY;

    public BackendMetricsProvider(
            boolean proxyBridgeMode,
            boolean proxyGuardOnlyMode,
            boolean databaseLockdown,
            String databaseTypeName,
            Supplier<String> proxyGuardModeSupplier,
            BooleanSupplier floodgateAvailableSupplier,
            Supplier<String> sjbModeSupplier,
            Supplier<Map<AccountType, Integer>> accountCountsSupplier,
            LongSupplier clockMillis,
            long cacheTtlMillis
    ) {
        this(
                () -> proxyBridgeMode,
                () -> proxyGuardOnlyMode,
                () -> databaseLockdown,
                () -> databaseTypeName,
                proxyGuardModeSupplier,
                floodgateAvailableSupplier,
                sjbModeSupplier,
                accountCountsSupplier,
                clockMillis,
                cacheTtlMillis
        );
    }

    public BackendMetricsProvider(
            BooleanSupplier proxyBridgeModeSupplier,
            BooleanSupplier proxyGuardOnlyModeSupplier,
            BooleanSupplier databaseLockdownSupplier,
            Supplier<String> databaseTypeSupplier,
            Supplier<String> proxyGuardModeSupplier,
            BooleanSupplier floodgateAvailableSupplier,
            Supplier<String> sjbModeSupplier,
            Supplier<Map<AccountType, Integer>> accountCountsSupplier,
            LongSupplier clockMillis,
            long cacheTtlMillis
    ) {
        this.proxyBridgeModeSupplier = Objects.requireNonNull(proxyBridgeModeSupplier);
        this.proxyGuardOnlyModeSupplier = Objects.requireNonNull(proxyGuardOnlyModeSupplier);
        this.databaseLockdownSupplier = Objects.requireNonNull(databaseLockdownSupplier);
        this.databaseTypeSupplier = Objects.requireNonNull(databaseTypeSupplier);
        this.proxyGuardModeSupplier = Objects.requireNonNull(proxyGuardModeSupplier);
        this.floodgateAvailableSupplier = Objects.requireNonNull(floodgateAvailableSupplier);
        this.sjbModeSupplier = Objects.requireNonNull(sjbModeSupplier);
        this.accountCountsSupplier = Objects.requireNonNull(accountCountsSupplier);
        this.clockMillis = Objects.requireNonNull(clockMillis);
        this.cacheTtlMillis = Math.max(0L, cacheTtlMillis);
    }

    public String getDatabaseType() {
        if (isProxyManaged()) {
            return "Proxy-Managed";
        }
        String raw = databaseTypeSupplier.get();
        if (raw == null || raw.isBlank()) {
            return "SQLITE";
        }
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    public String getProxyGuardStatus() {
        String mode = proxyGuardModeSupplier.get();
        if (mode == null || mode.isBlank()) {
            return "Disabled";
        }
        return "Enabled (" + mode.trim().toLowerCase(Locale.ROOT) + ")";
    }

    public String getSjbMode() {
        if (isProxyManaged()) {
            return "Proxy-Managed";
        }
        if (databaseLockdownSupplier.getAsBoolean()) {
            return "Unavailable";
        }
        if (!floodgateAvailableSupplier.getAsBoolean()) {
            return "Disabled (No Floodgate)";
        }
        String raw = sjbModeSupplier.get();
        return "BOTH".equalsIgnoreCase(raw) ? "BOTH" : "OFFICIAL";
    }

    /**
     * Returns total stored accounts for {@code SingleLineChart("registered_players")}.
     * Always returns {@code 0} (never {@code null}) when proxy-managed or locked down so bStats skips cleanly.
     */
    public int getRegisteredPlayersCount() {
        return getOrRefreshSnapshot().totalCount();
    }

    /**
     * Returns stored account distribution for {@code AdvancedPie("registered_account_types")}.
     * Returns an empty map when proxy-managed, locked down, or when zero accounts exist.
     */
    public Map<String, Integer> getRegisteredAccountTypes() {
        return getOrRefreshSnapshot().byType();
    }

    private boolean isProxyManaged() {
        return proxyBridgeModeSupplier.getAsBoolean() || proxyGuardOnlyModeSupplier.getAsBoolean();
    }

    private AccountSnapshot getOrRefreshSnapshot() {
        if (isProxyManaged() || databaseLockdownSupplier.getAsBoolean()) {
            return AccountSnapshot.EMPTY;
        }
        long now = clockMillis.getAsLong();
        AccountSnapshot current = cachedSnapshot;
        if (current.capturedAtMillis() != Long.MIN_VALUE && (now - current.capturedAtMillis()) < cacheTtlMillis) {
            return current;
        }
        synchronized (cacheLock) {
            current = cachedSnapshot;
            if (current.capturedAtMillis() != Long.MIN_VALUE && (now - current.capturedAtMillis()) < cacheTtlMillis) {
                return current;
            }
            try {
                Map<AccountType, Integer> raw = accountCountsSupplier.get();
                AccountSnapshot refreshed = buildSnapshot(raw, now);
                cachedSnapshot = refreshed;
                return refreshed;
            } catch (Throwable ignored) {
                return current.capturedAtMillis() != Long.MIN_VALUE ? current : AccountSnapshot.EMPTY;
            }
        }
    }

    private static AccountSnapshot buildSnapshot(Map<AccountType, Integer> raw, long now) {
        if (raw == null || raw.isEmpty()) {
            return new AccountSnapshot(0, Map.of(), now);
        }
        Map<String, Integer> byType = new LinkedHashMap<>();
        long sum = 0L;
        for (AccountType type : AccountType.values()) {
            int val = Math.max(0, raw.getOrDefault(type, 0));
            if (val > 0) {
                byType.put(type.name(), val);
                sum += val;
            }
        }
        int total = (int) Math.min(Integer.MAX_VALUE, sum);
        return new AccountSnapshot(total, Collections.unmodifiableMap(byType), now);
    }
}

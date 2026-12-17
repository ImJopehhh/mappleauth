package net.mappleproject.mappleauth.paper.metrics;

import net.mappleproject.mappleauth.model.AccountType;
import org.junit.jupiter.api.Test;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class BackendMetricsProviderTest {

    @Test
    void reportsStandaloneChartValuesAndCachesAccountCountsWithinTtl() {
        AtomicLong clock = new AtomicLong(1_000L);
        AtomicInteger dbCalls = new AtomicInteger(0);
        AtomicInteger crackCount = new AtomicInteger(12);

        BackendMetricsProvider provider = new BackendMetricsProvider(
                false,
                false,
                false,
                "MYSQL",
                () -> "disconnect",
                () -> true,
                () -> "BOTH",
                () -> {
                    dbCalls.incrementAndGet();
                    Map<AccountType, Integer> map = new EnumMap<>(AccountType.class);
                    map.put(AccountType.CRACK, crackCount.get());
                    map.put(AccountType.OFFICIAL, 5);
                    map.put(AccountType.BEDROCK, 3);
                    return map;
                },
                clock::get,
                300_000L
        );

        assertEquals("MYSQL", provider.getDatabaseType());
        assertEquals("Enabled (disconnect)", provider.getProxyGuardStatus());
        assertEquals("BOTH", provider.getSjbMode());
        assertEquals(20, provider.getRegisteredPlayersCount());
        assertEquals(Map.of("CRACK", 12, "OFFICIAL", 5, "BEDROCK", 3), provider.getRegisteredAccountTypes());
        assertEquals(1, dbCalls.get(), "Calls within cache TTL should share one DB snapshot");

        // Still inside TTL -> cached
        crackCount.set(99);
        clock.addAndGet(60_000L);
        assertEquals(20, provider.getRegisteredPlayersCount());
        assertEquals(1, dbCalls.get());

        // Past TTL -> refreshed
        clock.addAndGet(300_001L);
        assertEquals(107, provider.getRegisteredPlayersCount());
        assertEquals(Map.of("CRACK", 99, "OFFICIAL", 5, "BEDROCK", 3), provider.getRegisteredAccountTypes());
        assertEquals(2, dbCalls.get());
    }

    @Test
    void returnsNonNullZeroAndEmptyMapOnProxyManagedAndLockdownModes() {
        AtomicInteger dbCalls = new AtomicInteger(0);
        BackendMetricsProvider authLobby = new BackendMetricsProvider(
                true, false, false, null, () -> "drop", () -> false, () -> "OFFICIAL",
                () -> {
                    dbCalls.incrementAndGet();
                    return Map.of(AccountType.CRACK, 10);
                },
                System::currentTimeMillis,
                300_000L
        );

        assertEquals("Proxy-Managed", authLobby.getDatabaseType());
        assertEquals("Enabled (drop)", authLobby.getProxyGuardStatus());
        assertEquals("Proxy-Managed", authLobby.getSjbMode());
        assertEquals(0, authLobby.getRegisteredPlayersCount());
        assertTrue(authLobby.getRegisteredAccountTypes().isEmpty());
        assertEquals(0, dbCalls.get());

        BackendMetricsProvider proxyGuardOnly = new BackendMetricsProvider(
                false, true, false, null, () -> "disconnect", () -> false, () -> "OFFICIAL",
                () -> Map.of(), System::currentTimeMillis, 300_000L
        );
        assertEquals("Proxy-Managed", proxyGuardOnly.getDatabaseType());
        assertEquals("Proxy-Managed", proxyGuardOnly.getSjbMode());
        assertEquals(0, proxyGuardOnly.getRegisteredPlayersCount());

        BackendMetricsProvider standaloneNoFloodgate = new BackendMetricsProvider(
                false, false, false, "SQLITE", () -> null, () -> false, () -> "OFFICIAL",
                () -> Map.of(), System::currentTimeMillis, 300_000L
        );
        assertEquals("Disabled", standaloneNoFloodgate.getProxyGuardStatus());
        assertEquals("Disabled (No Floodgate)", standaloneNoFloodgate.getSjbMode());
        assertEquals(0, standaloneNoFloodgate.getRegisteredPlayersCount());
        assertTrue(standaloneNoFloodgate.getRegisteredAccountTypes().isEmpty());

        BackendMetricsProvider lockdown = new BackendMetricsProvider(
                false, false, true, "SQLITE", () -> null, () -> false, () -> "OFFICIAL",
                () -> Map.of(), System::currentTimeMillis, 300_000L
        );
        assertEquals("Unavailable", lockdown.getSjbMode());
        assertEquals(0, lockdown.getRegisteredPlayersCount());
        assertTrue(lockdown.getRegisteredAccountTypes().isEmpty());
    }
}

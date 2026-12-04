package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;

class PluginExecutorsTest {

    @Test
    void computesBoundedBcryptPoolSizeSafely() {
        assertEquals(2, PluginExecutors.computeBcryptPoolSize(1));
        assertEquals(2, PluginExecutors.computeBcryptPoolSize(4));
        assertEquals(4, PluginExecutors.computeBcryptPoolSize(8));
        assertEquals(4, PluginExecutors.computeBcryptPoolSize(32));
    }

    @Test
    void capsProxyBcryptPoolSizeOnLowCoreHosts() {
        assertEquals(1, PluginExecutors.computeBcryptPoolSize(2, true, 0));
        assertEquals(1, PluginExecutors.computeBcryptPoolSize(3, true, 0));
        assertEquals(2, PluginExecutors.computeBcryptPoolSize(4, true, 0));
        assertEquals(4, PluginExecutors.computeBcryptPoolSize(8, true, 0));
        assertEquals(3, PluginExecutors.computeBcryptPoolSize(2, true, 3));
        assertEquals(2, PluginExecutors.computeBcryptPoolSize(2, false, 0));
    }

    @Test
    void executesDbOnVirtualThreadAndBcryptOnNamedBoundedPool() throws Exception {
        PluginExecutors executors = new PluginExecutors();
        try {
            boolean isVirtual = CompletableFuture.supplyAsync(
                    () -> Thread.currentThread().isVirtual(),
                    executors.dbExecutor()
            ).get();
            assertTrue(isVirtual, "DB/I/O executor should use Java 21 virtual threads");

            String bcryptThreadName = CompletableFuture.supplyAsync(
                    () -> Thread.currentThread().getName(),
                    executors.bcryptExecutor()
            ).get();
            assertTrue(bcryptThreadName.startsWith("MappleAuth-BCrypt-"));
        } finally {
            executors.shutdown();
        }
    }
}

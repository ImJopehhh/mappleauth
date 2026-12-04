package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;

import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Separates blocking database/HTTP I/O (Java 21 virtual threads) from CPU-bound BCrypt work.
 */
public final class PluginExecutors {

    private final ExecutorService dbExecutor;
    private final ExecutorService bcryptExecutor;

    public PluginExecutors() {
        this(false, 0);
    }

    public PluginExecutors(boolean proxyMode, int configuredBcryptThreads) {
        this.dbExecutor = Executors.newVirtualThreadPerTaskExecutor();
        AtomicInteger counter = new AtomicInteger(1);
        int bcryptThreads = computeBcryptPoolSize(
                Runtime.getRuntime().availableProcessors(),
                proxyMode,
                configuredBcryptThreads
        );
        this.bcryptExecutor = Executors.newFixedThreadPool(bcryptThreads, runnable -> {
            Thread t = new Thread(runnable, "MappleAuth-BCrypt-" + counter.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    public static int computeBcryptPoolSize(int availableProcessors) {
        return computeBcryptPoolSize(availableProcessors, false, 0);
    }

    /**
     * Bounds BCrypt worker concurrency; low-core proxies (2-3 vCPUs) default to 1 worker
     * so concurrent logins never starve Netty packet forwarding.
     */
    public static int computeBcryptPoolSize(int availableProcessors, boolean proxyMode, int configuredThreads) {
        if (configuredThreads > 0) {
            return Math.max(1, Math.min(8, configuredThreads));
        }
        if (proxyMode && availableProcessors <= 3) {
            return 1;
        }
        return Math.max(2, Math.min(4, availableProcessors / 2));
    }

    public ExecutorService dbExecutor() {
        return dbExecutor;
    }

    public ExecutorService bcryptExecutor() {
        return bcryptExecutor;
    }

    public static Executor safeDbExecutor(PlatformAdapter platform) {
        if (platform != null && platform.getExecutors() != null) {
            return platform.getExecutors().dbExecutor();
        }
        return ForkJoinPool.commonPool();
    }

    public static Executor safeBcryptExecutor(PlatformAdapter platform) {
        if (platform != null && platform.getExecutors() != null) {
            return platform.getExecutors().bcryptExecutor();
        }
        return ForkJoinPool.commonPool();
    }

    public void shutdown() {
        shutdownPool(bcryptExecutor);
        shutdownPool(dbExecutor);
    }

    private void shutdownPool(ExecutorService pool) {
        pool.shutdown();
        try {
            if (!pool.awaitTermination(3, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}

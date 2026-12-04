package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.MappleAuth;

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
        this.dbExecutor = Executors.newVirtualThreadPerTaskExecutor();
        AtomicInteger counter = new AtomicInteger(1);
        int bcryptThreads = computeBcryptPoolSize(Runtime.getRuntime().availableProcessors());
        this.bcryptExecutor = Executors.newFixedThreadPool(bcryptThreads, runnable -> {
            Thread t = new Thread(runnable, "MappleAuth-BCrypt-" + counter.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    public static int computeBcryptPoolSize(int availableProcessors) {
        return Math.max(2, Math.min(4, availableProcessors / 2));
    }

    public ExecutorService dbExecutor() {
        return dbExecutor;
    }

    public ExecutorService bcryptExecutor() {
        return bcryptExecutor;
    }

    public static Executor safeDbExecutor(MappleAuth plugin) {
        if (plugin != null && plugin.getExecutors() != null) {
            return plugin.getExecutors().dbExecutor();
        }
        return ForkJoinPool.commonPool();
    }

    public static Executor safeBcryptExecutor(MappleAuth plugin) {
        if (plugin != null && plugin.getExecutors() != null) {
            return plugin.getExecutors().bcryptExecutor();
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

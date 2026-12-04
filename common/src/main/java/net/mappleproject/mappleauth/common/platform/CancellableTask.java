package net.mappleproject.mappleauth.common.platform;

@FunctionalInterface
public interface CancellableTask {
    void cancel();

    static void cancelQuietly(CancellableTask task) {
        if (task != null) {
            try {
                task.cancel();
            } catch (Throwable ignored) {
            }
        }
    }
}

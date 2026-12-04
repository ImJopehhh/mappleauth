package net.mappleproject.mappleauth.common.platform;

import net.mappleproject.mappleauth.util.PluginExecutors;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Logger;

/**
 * Platform adapter implemented by Paper, Velocity, and BungeeCord runtime entrypoints.
 */
public interface PlatformAdapter {

    Logger getLogger();

    Path getDataDirectory();

    PluginConfig getConfig();

    PluginExecutors getExecutors();

    boolean isProxy();

    boolean isPluginEnabled(String pluginName);

    Optional<PlatformPlayer> getPlayer(UUID uuid);

    Optional<PlatformPlayer> getPlayer(String username);

    Collection<? extends PlatformPlayer> getOnlinePlayers();

    void runAsync(Runnable task);

    CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds);

    void broadcastWithPermission(String permission, String miniMessage);

    default boolean isDebug() {
        PluginConfig cfg = getConfig();
        return cfg.getBoolean("settings.debug", cfg.getBoolean("debug", false));
    }

    default void debug(String message) {
        if (isDebug()) {
            getLogger().info("[Debug] " + message);
        }
    }

    default void debug(String subPrefix, String message) {
        if (isDebug()) {
            getLogger().info("[Debug] [" + subPrefix + "] " + message);
        }
    }
}

package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public class VelocityPlatformAdapter implements PlatformAdapter {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final VelocityMappleAuth plugin;
    private final ProxyServer proxy;
    private final Path dataDirectory;
    private final Logger julLogger;
    private final PluginConfig config;
    private final PluginExecutors executors;

    public VelocityPlatformAdapter(
            VelocityMappleAuth plugin,
            ProxyServer proxy,
            Path dataDirectory,
            Logger julLogger,
            PluginConfig config,
            PluginExecutors executors
    ) {
        this.plugin = plugin;
        this.proxy = proxy;
        this.dataDirectory = dataDirectory;
        this.julLogger = julLogger;
        this.config = config;
        this.executors = executors;
    }

    public ProxyServer getProxy() {
        return proxy;
    }

    public PlatformPlayer wrapPlayer(Player player) {
        return new VelocityPlatformPlayer(player);
    }

    public PlatformCommandSender wrapSender(CommandSource source) {
        if (source instanceof Player player) {
            return wrapPlayer(player);
        }
        return new VelocityCommandSender(source, "CONSOLE");
    }

    @Override
    public Logger getLogger() {
        return julLogger;
    }

    @Override
    public Path getDataDirectory() {
        return dataDirectory;
    }

    @Override
    public PluginConfig getConfig() {
        return config;
    }

    @Override
    public PluginExecutors getExecutors() {
        return executors;
    }

    @Override
    public boolean isProxy() {
        return true;
    }

    @Override
    public boolean isPluginEnabled(String pluginName) {
        if (pluginName == null || pluginName.isBlank()) {
            return false;
        }
        return proxy.getPluginManager().isLoaded(pluginName.toLowerCase(Locale.ROOT));
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(UUID uuid) {
        return proxy.getPlayer(uuid).map(this::wrapPlayer);
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(String username) {
        return proxy.getPlayer(username).map(this::wrapPlayer);
    }

    @Override
    public Collection<? extends PlatformPlayer> getOnlinePlayers() {
        return proxy.getAllPlayers().stream().map(this::wrapPlayer).toList();
    }

    @Override
    public void runAsync(Runnable task) {
        proxy.getScheduler().buildTask(plugin, task).schedule();
    }

    @Override
    public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) {
        ScheduledTask scheduled = proxy.getScheduler()
                .buildTask(plugin, task)
                .delay(Math.max(1L, delaySeconds), TimeUnit.SECONDS)
                .repeat(Math.max(1L, periodSeconds), TimeUnit.SECONDS)
                .schedule();
        return scheduled::cancel;
    }

    @Override
    public void broadcastWithPermission(String permission, String miniMessage) {
        Component component = MM.deserialize(miniMessage != null ? miniMessage : "");
        for (Player player : proxy.getAllPlayers()) {
            if (net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(
                    p -> wrapPlayer(player).hasPermission(p), permission)) {
                player.sendMessage(component);
            }
        }
    }
}

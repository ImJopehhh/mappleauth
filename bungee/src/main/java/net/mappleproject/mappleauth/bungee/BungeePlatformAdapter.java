package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.md_5.bungee.api.CommandSender;
import net.md_5.bungee.api.ProxyServer;
import net.md_5.bungee.api.chat.BaseComponent;
import net.md_5.bungee.api.connection.ProxiedPlayer;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.api.scheduler.ScheduledTask;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public class BungeePlatformAdapter implements PlatformAdapter {

    private final Plugin plugin;
    private final ProxyServer proxy;
    private final PluginConfig config;
    private final PluginExecutors executors;

    public BungeePlatformAdapter(Plugin plugin, PluginConfig config, PluginExecutors executors) {
        this.plugin = plugin;
        this.proxy = plugin.getProxy();
        this.config = config;
        this.executors = executors;
    }

    public ProxyServer getProxy() {
        return proxy;
    }

    public PlatformPlayer wrapPlayer(ProxiedPlayer player) {
        return new BungeePlatformPlayer(player);
    }

    public PlatformCommandSender wrapSender(CommandSender sender) {
        if (sender instanceof ProxiedPlayer player) {
            return wrapPlayer(player);
        }
        return new BungeeCommandSender(sender);
    }

    @Override
    public Logger getLogger() {
        return plugin.getLogger();
    }

    @Override
    public Path getDataDirectory() {
        return plugin.getDataFolder().toPath();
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
        if (proxy.getPluginManager().getPlugin(pluginName) != null) {
            return true;
        }
        return proxy.getPluginManager().getPlugins().stream()
                .anyMatch(p -> p.getDescription() != null && p.getDescription().getName().equalsIgnoreCase(pluginName));
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(UUID uuid) {
        ProxiedPlayer player = proxy.getPlayer(uuid);
        return player != null ? Optional.of(wrapPlayer(player)) : Optional.empty();
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(String username) {
        ProxiedPlayer player = proxy.getPlayer(username);
        return player != null ? Optional.of(wrapPlayer(player)) : Optional.empty();
    }

    @Override
    public Collection<? extends PlatformPlayer> getOnlinePlayers() {
        return proxy.getPlayers().stream().map(this::wrapPlayer).toList();
    }

    @Override
    public void runAsync(Runnable task) {
        proxy.getScheduler().runAsync(plugin, task);
    }

    @Override
    public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) {
        ScheduledTask scheduled = proxy.getScheduler().schedule(
                plugin,
                task,
                Math.max(1L, delaySeconds),
                Math.max(1L, periodSeconds),
                TimeUnit.SECONDS
        );
        return scheduled::cancel;
    }

    @Override
    public void broadcastWithPermission(String permission, String miniMessage) {
        BaseComponent[] components = BungeeMiniMessage.toComponents(miniMessage);
        for (ProxiedPlayer player : proxy.getPlayers()) {
            if (net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(
                    p -> wrapPlayer(player).hasPermission(p), permission)) {
                player.sendMessage(components);
            }
        }
    }
}

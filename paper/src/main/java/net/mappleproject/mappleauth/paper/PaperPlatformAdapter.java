package net.mappleproject.mappleauth.paper;

import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;
import java.util.logging.Logger;

public class PaperPlatformAdapter implements PlatformAdapter {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final PluginConfig configAdapter;

    public PaperPlatformAdapter(MappleAuth plugin) {
        this.plugin = plugin;
        this.configAdapter = new PaperConfigAdapter(plugin);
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
        return configAdapter;
    }

    @Override
    public PluginExecutors getExecutors() {
        return plugin.getExecutors();
    }

    @Override
    public boolean isProxy() {
        return false;
    }

    @Override
    public boolean isPluginEnabled(String pluginName) {
        return Bukkit.getPluginManager().isPluginEnabled(pluginName);
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(UUID uuid) {
        if (uuid == null) return Optional.empty();
        Player player = Bukkit.getPlayer(uuid);
        return player != null ? Optional.of(new PaperPlatformPlayer(plugin, player)) : Optional.empty();
    }

    @Override
    public Optional<PlatformPlayer> getPlayer(String username) {
        if (username == null) return Optional.empty();
        Player player = Bukkit.getPlayerExact(username);
        return player != null ? Optional.of(new PaperPlatformPlayer(plugin, player)) : Optional.empty();
    }

    @Override
    public Collection<? extends PlatformPlayer> getOnlinePlayers() {
        return Bukkit.getOnlinePlayers().stream()
                .map(p -> new PaperPlatformPlayer(plugin, p))
                .toList();
    }

    @Override
    public void runAsync(Runnable task) {
        SchedulerUtil.runAsync(plugin, task);
    }

    @Override
    public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) {
        ScheduledTask scheduled = SchedulerUtil.runAsyncTimer(plugin, task, delaySeconds, periodSeconds);
        return () -> SchedulerUtil.cancel(scheduled);
    }

    @Override
    public void broadcastWithPermission(String permission, String miniMessage) {
        var component = MM.deserialize(miniMessage);
        for (Player staff : Bukkit.getOnlinePlayers()) {
            if (staff.isOp()
                    || net.mappleproject.mappleauth.util.PermissionNodes.hasHierarchicalPermission(staff::hasPermission, permission)) {
                SchedulerUtil.runEntity(plugin, staff, () -> staff.sendMessage(component));
            }
        }
    }
}

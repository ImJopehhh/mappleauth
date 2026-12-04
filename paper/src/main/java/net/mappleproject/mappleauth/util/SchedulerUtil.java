package net.mappleproject.mappleauth.util;

import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.util.concurrent.TimeUnit;

/**
 * Unified Paper/Folia/Purpur scheduler adapter replacing legacy BukkitScheduler.
 */
public final class SchedulerUtil {

    private SchedulerUtil() {}

    public static long clampTicks(long ticks) {
        return Math.max(1L, ticks);
    }

    public static void runEntity(Plugin plugin, Player player, Runnable task) {
        if (player == null) {
            return;
        }
        player.getScheduler().run(plugin, scheduled -> task.run(), null);
    }

    public static ScheduledTask runEntityDelayed(Plugin plugin, Player player, Runnable task, long delayTicks) {
        if (player == null) {
            return null;
        }
        return player.getScheduler().runDelayed(plugin, scheduled -> task.run(), null, clampTicks(delayTicks));
    }

    public static ScheduledTask runEntityTimer(Plugin plugin, Player player, Runnable task, long delayTicks, long periodTicks) {
        if (player == null) {
            return null;
        }
        return player.getScheduler().runAtFixedRate(
                plugin, scheduled -> task.run(), null, clampTicks(delayTicks), clampTicks(periodTicks)
        );
    }

    public static void runSender(Plugin plugin, CommandSender sender, Runnable task) {
        if (sender instanceof Player player) {
            runEntity(plugin, player, task);
        } else {
            runGlobal(plugin, task);
        }
    }

    public static void runGlobal(Plugin plugin, Runnable task) {
        Bukkit.getGlobalRegionScheduler().run(plugin, scheduled -> task.run());
    }

    public static ScheduledTask runGlobalDelayed(Plugin plugin, Runnable task, long delayTicks) {
        return Bukkit.getGlobalRegionScheduler().runDelayed(plugin, scheduled -> task.run(), clampTicks(delayTicks));
    }

    public static void runAsync(Plugin plugin, Runnable task) {
        Bukkit.getAsyncScheduler().runNow(plugin, scheduled -> task.run());
    }

    public static ScheduledTask runAsyncTimer(Plugin plugin, Runnable task, long initialDelaySeconds, long periodSeconds) {
        return Bukkit.getAsyncScheduler().runAtFixedRate(
                plugin,
                scheduled -> task.run(),
                Math.max(0L, initialDelaySeconds),
                Math.max(1L, periodSeconds),
                TimeUnit.SECONDS
        );
    }

    public static void cancel(ScheduledTask task) {
        if (task != null) {
            task.cancel();
        }
    }
}

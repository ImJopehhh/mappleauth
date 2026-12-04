package net.mappleproject.mappleauth.floodgate;

import net.mappleproject.mappleauth.MappleAuth;
import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;
import org.geysermc.floodgate.api.FloodgateApi;
import org.geysermc.floodgate.api.player.FloodgatePlayer;

import java.util.UUID;

public class FloodgateService {

    private final MappleAuth plugin;
    private final boolean floodgateInstalled;

    public FloodgateService(MappleAuth plugin) {
        this.plugin = plugin;
        this.floodgateInstalled = Bukkit.getPluginManager().isPluginEnabled("floodgate");
        if (floodgateInstalled) {
            plugin.getLogger().info("Floodgate detected! Bedrock auto-login and SJB enabled.");
        } else {
            plugin.getLogger().info("Floodgate not found. Running in Java-only mode (Bedrock/SJB disabled).");
        }
    }

    public boolean isFloodgateInstalled() {
        return floodgateInstalled;
    }

    public boolean isSjbAvailable() {
        return isSjbAvailable(floodgateInstalled);
    }

    public static boolean isSjbAvailable(boolean floodgateInstalled) {
        return floodgateInstalled;
    }

    public boolean isBedrockPlayer(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return false;
        }
        try {
            return FloodgateApi.getInstance().isFloodgatePlayer(uuid);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public boolean isFloodgateId(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return false;
        }
        try {
            return FloodgateApi.getInstance().isFloodgateId(uuid);
        } catch (Throwable ignored) {
            return uuid.getMostSignificantBits() == 9L;
        }
    }

    public String getPlayerPrefix() {
        if (!floodgateInstalled) {
            return plugin.getConfig().getString("settings.bedrock.prefix", ".");
        }
        try {
            String p = FloodgateApi.getInstance().getPlayerPrefix();
            return p != null ? p : plugin.getConfig().getString("settings.bedrock.prefix", ".");
        } catch (Throwable ignored) {
            return plugin.getConfig().getString("settings.bedrock.prefix", ".");
        }
    }

    public boolean isBedrockUsername(String username) {
        return isBedrockUsername(floodgateInstalled, getPlayerPrefix(), username);
    }

    public static boolean isBedrockUsername(boolean floodgateInstalled, String prefix, String username) {
        if (!floodgateInstalled || prefix == null || prefix.isEmpty() || username == null || username.isEmpty()) {
            return false;
        }
        return username.startsWith(prefix);
    }

    public static boolean isVerifiedBedrockIdentity(boolean floodgateInstalled, boolean floodgateApiPlayer, boolean floodgateUuid) {
        return floodgateInstalled && (floodgateApiPlayer || floodgateUuid);
    }

    public String getBedrockXuid(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return null;
        }
        try {
            FloodgatePlayer player = FloodgateApi.getInstance().getPlayer(uuid);
            return player != null ? player.getXuid() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    public String getBedrockUsername(UUID uuid) {
        if (!floodgateInstalled || uuid == null) {
            return null;
        }
        try {
            FloodgatePlayer player = FloodgateApi.getInstance().getPlayer(uuid);
            return player != null ? player.getUsername() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }
}

package net.mappleproject.mappleauth.limbo;

import net.mappleproject.mappleauth.common.platform.PluginConfig;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.block.Block;

import java.util.List;
import java.util.Locale;

/**
 * Resolves configured join-spawn placement rules for Auth-Lobby and Standalone Paper servers.
 */
public final class JoinSpawnPolicy {

    public enum JoinSpawnMode {
        NONE,
        WORLD_SPAWN,
        CUSTOM
    }

    public enum JoinSpawnScope {
        ALL,
        UNAUTHENTICATED_ONLY
    }

    private JoinSpawnPolicy() {
    }

    public static JoinSpawnMode resolveMode(String rawMode, boolean isProxyBridgeMode) {
        JoinSpawnMode defaultMode = isProxyBridgeMode ? JoinSpawnMode.WORLD_SPAWN : JoinSpawnMode.NONE;
        if (rawMode == null || rawMode.isBlank()) {
            return defaultMode;
        }
        String normalized = rawMode.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "NONE" -> JoinSpawnMode.NONE;
            case "WORLD_SPAWN" -> JoinSpawnMode.WORLD_SPAWN;
            case "CUSTOM" -> JoinSpawnMode.CUSTOM;
            default -> defaultMode;
        };
    }

    public static JoinSpawnScope resolveScope(String rawScope, boolean isProxyBridgeMode) {
        JoinSpawnScope defaultScope = isProxyBridgeMode ? JoinSpawnScope.ALL : JoinSpawnScope.UNAUTHENTICATED_ONLY;
        if (rawScope == null || rawScope.isBlank()) {
            return defaultScope;
        }
        String normalized = rawScope.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "ALL" -> JoinSpawnScope.ALL;
            case "UNAUTHENTICATED_ONLY" -> JoinSpawnScope.UNAUTHENTICATED_ONLY;
            default -> defaultScope;
        };
    }

    public static JoinSpawnMode resolveMode(PluginConfig config, boolean isProxyBridgeMode) {
        if (config == null) {
            return isProxyBridgeMode ? JoinSpawnMode.WORLD_SPAWN : JoinSpawnMode.NONE;
        }
        return resolveMode(config.getString("settings.join-spawn.mode", null), isProxyBridgeMode);
    }

    public static JoinSpawnScope resolveScope(PluginConfig config, boolean isProxyBridgeMode) {
        if (config == null) {
            return isProxyBridgeMode ? JoinSpawnScope.ALL : JoinSpawnScope.UNAUTHENTICATED_ONLY;
        }
        return resolveScope(config.getString("settings.join-spawn.scope", null), isProxyBridgeMode);
    }

    public static Location resolveTargetLocation(PluginConfig config, boolean isProxyBridgeMode, World fallbackWorld) {
        JoinSpawnMode mode = resolveMode(config, isProxyBridgeMode);
        if (mode == JoinSpawnMode.NONE) {
            return null;
        }

        World primaryWorld = fallbackWorld;
        if (primaryWorld == null) {
            List<World> worlds = Bukkit.getWorlds();
            if (!worlds.isEmpty()) {
                primaryWorld = worlds.get(0);
            }
        }

        if (mode == JoinSpawnMode.WORLD_SPAWN) {
            return primaryWorld != null ? snapDownToSafeFloor(primaryWorld.getSpawnLocation()) : null;
        }

        String worldName = config != null ? config.getString("settings.join-spawn.custom.world", "world") : "world";
        World customWorld = (worldName != null && !worldName.isBlank()) ? Bukkit.getWorld(worldName.trim()) : null;
        if (customWorld == null) {
            customWorld = primaryWorld;
        }
        if (customWorld == null) {
            return null;
        }
        double x = parseDouble(config != null ? config.getString("settings.join-spawn.custom.x", "0.0") : "0.0", 0.0);
        double y = parseDouble(config != null ? config.getString("settings.join-spawn.custom.y", "64.0") : "64.0", 64.0);
        double z = parseDouble(config != null ? config.getString("settings.join-spawn.custom.z", "0.0") : "0.0", 0.0);
        float yaw = (float) parseDouble(config != null ? config.getString("settings.join-spawn.custom.yaw", "0.0") : "0.0", 0.0);
        float pitch = (float) parseDouble(config != null ? config.getString("settings.join-spawn.custom.pitch", "0.0") : "0.0", 0.0);
        return new Location(customWorld, x, y, z, yaw, pitch);
    }

    /**
     * If world spawn coordinates sit above dug/air blocks (e.g. modified terrain near spawn),
     * snaps downward up to 16 blocks to the first solid floor with 2 passable blocks above it
     * so joining players do not spawn mid-air while preserving indoor ceilings.
     */
    static Location snapDownToSafeFloor(Location raw) {
        if (raw == null || raw.getWorld() == null) {
            return raw;
        }
        World world = raw.getWorld();
        int bx = raw.getBlockX();
        int by = raw.getBlockY();
        int bz = raw.getBlockZ();
        int minY = world.getMinHeight();
        if (isSolidFloor(world.getBlockAt(bx, by - 1, bz))) {
            return raw;
        }
        for (int offset = 2; offset <= 16; offset++) {
            int floorY = by - offset;
            if (floorY < minY) {
                break;
            }
            if (isSolidFloor(world.getBlockAt(bx, floorY, bz))
                    && isPassableSpace(world.getBlockAt(bx, floorY + 1, bz))
                    && isPassableSpace(world.getBlockAt(bx, floorY + 2, bz))) {
                Location snapped = raw.clone();
                snapped.setY(floorY + 1.0);
                return snapped;
            }
        }
        return raw;
    }

    private static boolean isSolidFloor(Block block) {
        return block != null && !block.isPassable() && !block.isLiquid();
    }

    private static boolean isPassableSpace(Block block) {
        return block == null || block.isPassable();
    }

    private static double parseDouble(String raw, double def) {
        if (raw == null || raw.isBlank()) {
            return def;
        }
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }
}

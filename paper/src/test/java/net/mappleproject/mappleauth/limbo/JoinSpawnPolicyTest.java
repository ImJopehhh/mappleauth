package net.mappleproject.mappleauth.limbo;

import net.mappleproject.mappleauth.limbo.JoinSpawnPolicy.JoinSpawnMode;
import net.mappleproject.mappleauth.limbo.JoinSpawnPolicy.JoinSpawnScope;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.block.Block;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class JoinSpawnPolicyTest {

    @Test
    void bridgeDefaultsToWorldSpawnAllWhileStandaloneDefaultsToNoneUnauthenticatedOnly() {
        assertEquals(JoinSpawnMode.WORLD_SPAWN, JoinSpawnPolicy.resolveMode((String) null, true));
        assertEquals(JoinSpawnScope.ALL, JoinSpawnPolicy.resolveScope((String) null, true));

        assertEquals(JoinSpawnMode.NONE, JoinSpawnPolicy.resolveMode((String) null, false));
        assertEquals(JoinSpawnScope.UNAUTHENTICATED_ONLY, JoinSpawnPolicy.resolveScope((String) null, false));
    }

    @Test
    void parsesExplicitConfigValuesAndRejectsUnknownSafelyToDefaults() {
        assertEquals(JoinSpawnMode.CUSTOM, JoinSpawnPolicy.resolveMode("custom", false));
        assertEquals(JoinSpawnMode.WORLD_SPAWN, JoinSpawnPolicy.resolveMode("WORLD_SPAWN", false));
        assertEquals(JoinSpawnMode.NONE, JoinSpawnPolicy.resolveMode("invalid-mode", false));
        assertEquals(JoinSpawnMode.WORLD_SPAWN, JoinSpawnPolicy.resolveMode("invalid-mode", true));

        assertEquals(JoinSpawnScope.ALL, JoinSpawnPolicy.resolveScope("all", false));
        assertEquals(JoinSpawnScope.UNAUTHENTICATED_ONLY, JoinSpawnPolicy.resolveScope("unauthenticated_only", true));
        assertEquals(JoinSpawnScope.ALL, JoinSpawnPolicy.resolveScope("invalid-scope", true));
    }

    @Test
    void snapDownToSafeFloorAvoidsMidAirWorldSpawnOverDugHole() {
        Set<Integer> solidY = Set.of(70);
        World world = (World) Proxy.newProxyInstance(
                World.class.getClassLoader(),
                new Class<?>[]{World.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getMinHeight" -> -64;
                    case "getBlockAt" -> {
                        int y = (Integer) a[1];
                        boolean solid = solidY.contains(y);
                        yield Proxy.newProxyInstance(
                                Block.class.getClassLoader(),
                                new Class<?>[]{Block.class},
                                (bp, bm, ba) -> switch (bm.getName()) {
                                    case "isPassable" -> !solid;
                                    case "isLiquid" -> false;
                                    default -> null;
                                }
                        );
                    }
                    default -> null;
                }
        );

        Location rawAirSpawn = new Location(world, 96.5, 73.0, 384.5, 90.0f, 15.0f);
        Location snapped = JoinSpawnPolicy.snapDownToSafeFloor(rawAirSpawn);
        assertEquals(71.0, snapped.getY(), 0.001, "Should snap feet onto solid block at y=70 -> y=71.0");
        assertEquals(90.0f, snapped.getYaw(), 0.001f);

        Location alreadyOnGround = new Location(world, 96.5, 71.0, 384.5);
        Location untouched = JoinSpawnPolicy.snapDownToSafeFloor(alreadyOnGround);
        assertEquals(71.0, untouched.getY(), 0.001);
    }
}

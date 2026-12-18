package net.mappleproject.mappleauth.limbo;

import net.mappleproject.mappleauth.limbo.AuthLimboManager.MovementSnapshot;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.NamespacedKey;
import org.bukkit.block.Block;
import org.bukkit.block.data.BlockData;
import org.bukkit.entity.Player;
import org.bukkit.event.block.Action;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerKickEvent;
import org.bukkit.event.player.PlayerToggleFlightEvent;
import org.bukkit.persistence.PersistentDataContainer;
import org.bukkit.persistence.PersistentDataType;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class AuthLimboMovementTest {

    private static final NamespacedKey FLY_KEY = new NamespacedKey("mappleauth", "limbo_fly_grant");

    @Test
    void ghostBlockResyncAndAntiFlyKickGuardsTriggerForUnauthenticatedPlayer() {
        UUID uuid = UUID.randomUUID();
        List<Location> syncedBlocks = new ArrayList<>();
        AuthLimboManager manager = new AuthLimboManager(null);
        manager.beginBridgeHold(uuid);

        BlockData blockData = (BlockData) Proxy.newProxyInstance(
                BlockData.class.getClassLoader(),
                new Class<?>[]{BlockData.class},
                (p, m, a) -> null
        );
        Location blockLoc = new Location(null, 10, 64, 20);
        Block block = (Block) Proxy.newProxyInstance(
                Block.class.getClassLoader(),
                new Class<?>[]{Block.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getLocation" -> blockLoc;
                    case "getBlockData" -> blockData;
                    default -> null;
                }
        );
        Player player = (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getUniqueId" -> uuid;
                    case "sendBlockChange" -> {
                        if (a != null && a.length >= 1 && a[0] instanceof Location loc) {
                            syncedBlocks.add(loc);
                        }
                        yield null;
                    }
                    default -> null;
                }
        );

        AuthLimboListener listener = new AuthLimboListener(null, manager);

        PlayerInteractEvent interactEvent = new PlayerInteractEvent(
                player, Action.LEFT_CLICK_BLOCK, null, block, org.bukkit.block.BlockFace.UP
        );
        listener.onPlayerInteract(interactEvent);
        assertTrue(interactEvent.isCancelled());
        assertEquals(1, syncedBlocks.size());

        BlockBreakEvent breakEvent = new BlockBreakEvent(block, player);
        listener.onBlockBreak(breakEvent);
        assertTrue(breakEvent.isCancelled());
        assertEquals(2, syncedBlocks.size());

        PlayerToggleFlightEvent toggleFlight = new PlayerToggleFlightEvent(player, true);
        listener.onToggleFlight(toggleFlight);
        assertTrue(toggleFlight.isCancelled());

        PlayerKickEvent flyKick = new PlayerKickEvent(
                player,
                net.kyori.adventure.text.Component.text("Flying is not enabled on this server"),
                net.kyori.adventure.text.Component.empty(),
                PlayerKickEvent.Cause.FLYING_PLAYER
        );
        listener.onPlayerKick(flyKick);
        assertTrue(flyKick.isCancelled());
    }

    @Test
    void temporaryAllowFlightMarksPdcRestoresStateAndCleansStaleCrashGrants() {
        Map<NamespacedKey, Object> pdcMap = new HashMap<>();
        PersistentDataContainer pdc = (PersistentDataContainer) Proxy.newProxyInstance(
                PersistentDataContainer.class.getClassLoader(),
                new Class<?>[]{PersistentDataContainer.class},
                (p, m, a) -> switch (m.getName()) {
                    case "set" -> {
                        pdcMap.put((NamespacedKey) a[0], a[2]);
                        yield null;
                    }
                    case "has" -> pdcMap.containsKey((NamespacedKey) a[0]);
                    case "remove" -> {
                        pdcMap.remove((NamespacedKey) a[0]);
                        yield null;
                    }
                    default -> null;
                }
        );

        final boolean[] allowFlight = {false};
        final boolean[] flying = {false};
        final float[] fallDistance = {14.5f};

        Player player = (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getUniqueId" -> UUID.randomUUID();
                    case "getAllowFlight" -> allowFlight[0];
                    case "setAllowFlight" -> { allowFlight[0] = (boolean) a[0]; yield null; }
                    case "isFlying" -> flying[0];
                    case "setFlying" -> { flying[0] = (boolean) a[0]; yield null; }
                    case "getFallDistance" -> fallDistance[0];
                    case "setFallDistance" -> { fallDistance[0] = (float) a[0]; yield null; }
                    case "getPersistentDataContainer" -> pdc;
                    default -> null;
                }
        );

        // Apply temporary Limbo hold
        MovementSnapshot snap = AuthLimboManager.applyTemporaryFlightHold(player, FLY_KEY, null);
        assertTrue(allowFlight[0]);
        assertTrue(pdcMap.containsKey(FLY_KEY));
        assertEquals(14.5f, snap.savedFallDistance());

        // Restore on /login or PlayerQuitEvent clears temporary allowFlight and preserves fallDistance
        fallDistance[0] = 0.0f;
        AuthLimboManager.restoreMovementSnapshot(player, FLY_KEY, snap);
        assertFalse(allowFlight[0]);
        assertFalse(flying[0]);
        assertEquals(14.5f, fallDistance[0]);
        assertFalse(pdcMap.containsKey(FLY_KEY));

        // Simulate JVM crash leaving PDC marker + allowFlight=true saved in playerdata
        allowFlight[0] = true;
        flying[0] = true;
        pdcMap.put(FLY_KEY, (byte) 1);
        AuthLimboManager.clearStaleLimboFlight(player, FLY_KEY);
        assertFalse(allowFlight[0]);
        assertFalse(flying[0]);
        assertFalse(pdcMap.containsKey(FLY_KEY));

        // Legitimate plugin /fly (no PDC marker) is never revoked
        allowFlight[0] = true;
        flying[0] = true;
        AuthLimboManager.clearStaleLimboFlight(player, FLY_KEY);
        assertTrue(allowFlight[0]);
        assertTrue(flying[0]);
    }

    @Test
    void rightClickInteractResyncsAdjacentBlockAndInventoryAndReleaseAlwaysUpdatesInventory() {
        UUID uuid = UUID.randomUUID();
        List<Location> syncedBlocks = new ArrayList<>();
        final int[] updateInvCount = {0};
        AuthLimboManager manager = new AuthLimboManager(null);
        manager.beginBridgeHold(uuid);

        BlockData blockData = (BlockData) Proxy.newProxyInstance(
                BlockData.class.getClassLoader(),
                new Class<?>[]{BlockData.class},
                (p, m, a) -> null
        );
        Location clickedLoc = new Location(null, 96, 71, 384);
        Location adjacentLoc = new Location(null, 96, 72, 384);
        Block adjacentBlock = (Block) Proxy.newProxyInstance(
                Block.class.getClassLoader(),
                new Class<?>[]{Block.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getLocation" -> adjacentLoc;
                    case "getBlockData" -> blockData;
                    default -> null;
                }
        );
        Block clickedBlock = (Block) Proxy.newProxyInstance(
                Block.class.getClassLoader(),
                new Class<?>[]{Block.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getLocation" -> clickedLoc;
                    case "getBlockData" -> blockData;
                    case "getRelative" -> adjacentBlock;
                    default -> null;
                }
        );

        Map<NamespacedKey, Object> pdcMap = new HashMap<>();
        PersistentDataContainer pdc = (PersistentDataContainer) Proxy.newProxyInstance(
                PersistentDataContainer.class.getClassLoader(),
                new Class<?>[]{PersistentDataContainer.class},
                (p, m, a) -> switch (m.getName()) {
                    case "set" -> { pdcMap.put((NamespacedKey) a[0], a[2]); yield null; }
                    case "has" -> pdcMap.containsKey((NamespacedKey) a[0]);
                    case "remove" -> { pdcMap.remove((NamespacedKey) a[0]); yield null; }
                    default -> null;
                }
        );

        Map<NamespacedKey, org.bukkit.attribute.AttributeModifier> breakMods = new HashMap<>();
        org.bukkit.attribute.AttributeInstance breakInst = (org.bukkit.attribute.AttributeInstance) Proxy.newProxyInstance(
                org.bukkit.attribute.AttributeInstance.class.getClassLoader(),
                new Class<?>[]{org.bukkit.attribute.AttributeInstance.class},
                (ap, am, aa) -> switch (am.getName()) {
                    case "getModifier" -> aa[0] instanceof net.kyori.adventure.key.Key k ? breakMods.get(NamespacedKey.fromString(k.asString())) : null;
                    case "addTransientModifier" -> {
                        org.bukkit.attribute.AttributeModifier mod = (org.bukkit.attribute.AttributeModifier) aa[0];
                        breakMods.put(mod.getKey(), mod);
                        yield null;
                    }
                    case "removeModifier" -> {
                        if (aa[0] instanceof net.kyori.adventure.key.Key k) {
                            breakMods.remove(NamespacedKey.fromString(k.asString()));
                        }
                        yield null;
                    }
                    default -> null;
                }
        );

        Player player = (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getUniqueId" -> uuid;
                    case "getName" -> "MYVICE";
                    case "getPersistentDataContainer" -> pdc;
                    case "sendBlockChange" -> {
                        if (a != null && a.length >= 1 && a[0] instanceof Location loc) {
                            syncedBlocks.add(loc);
                        }
                        yield null;
                    }
                    case "updateInventory" -> {
                        updateInvCount[0]++;
                        yield null;
                    }
                    default -> null;
                }
        );

        AuthLimboListener listener = new AuthLimboListener(null, manager);
        PlayerInteractEvent rightClick = new PlayerInteractEvent(
                player, Action.RIGHT_CLICK_BLOCK, null, clickedBlock, org.bukkit.block.BlockFace.UP
        );
        listener.onPlayerInteract(rightClick);
        assertTrue(rightClick.isCancelled());
        assertEquals(List.of(clickedLoc, adjacentLoc), syncedBlocks);
        assertEquals(1, updateInvCount[0], "Right-click cancel in Limbo must resync inventory");

        AuthLimboManager.applyZeroScalarModifier(breakInst, AuthLimboManager.LIMBO_BREAK_SPEED_KEY);
        assertTrue(breakMods.containsKey(AuthLimboManager.LIMBO_BREAK_SPEED_KEY));
        assertEquals(-1.0, breakMods.get(AuthLimboManager.LIMBO_BREAK_SPEED_KEY).getAmount());
        assertEquals(
                org.bukkit.attribute.AttributeModifier.Operation.MULTIPLY_SCALAR_1,
                breakMods.get(AuthLimboManager.LIMBO_BREAK_SPEED_KEY).getOperation()
        );
        AuthLimboManager.removeAttributeModifier(breakInst, AuthLimboManager.LIMBO_BREAK_SPEED_KEY);
        assertTrue(breakMods.isEmpty());

        // Even when hide-inventory was false (never added to hideInventoryPlayers), releaseFromLimbo must sync inventory
        manager.releaseFromLimbo(player);
        assertEquals(2, updateInvCount[0], "releaseFromLimbo must always call updateInventory() to clear client prediction desync");
    }

    @Test
    void limboAllowsHotbarSlotSelectionWhileKeepingDropAndSwapBlocked() {
        UUID uuid = UUID.randomUUID();
        AuthLimboManager manager = new AuthLimboManager(null);
        manager.beginBridgeHold(uuid);

        Player player = (Player) Proxy.newProxyInstance(
                Player.class.getClassLoader(),
                new Class<?>[]{Player.class},
                (p, m, a) -> "getUniqueId".equals(m.getName()) ? uuid : null
        );
        AuthLimboListener listener = new AuthLimboListener(null, manager);

        boolean hasItemHeldHandler = java.util.Arrays.stream(AuthLimboListener.class.getDeclaredMethods())
                .anyMatch(method -> java.util.Arrays.asList(method.getParameterTypes())
                        .contains(org.bukkit.event.player.PlayerItemHeldEvent.class));
        assertFalse(hasItemHeldHandler, "Limbo must allow switching/holding items in hotbar slots");

        org.bukkit.event.player.PlayerSwapHandItemsEvent swapEvent =
                new org.bukkit.event.player.PlayerSwapHandItemsEvent(player, null, null);
        listener.onSwapHandItems(swapEvent);
        assertTrue(swapEvent.isCancelled(), "Offhand swap in Limbo must still be cancelled");
    }
}

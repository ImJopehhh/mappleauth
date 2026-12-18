package net.mappleproject.mappleauth.limbo;

import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.NamespacedKey;
import org.bukkit.Sound;
import org.bukkit.attribute.Attribute;
import org.bukkit.attribute.AttributeInstance;
import org.bukkit.attribute.AttributeModifier;
import org.bukkit.entity.Player;
import org.bukkit.persistence.PersistentDataContainer;
import org.bukkit.persistence.PersistentDataType;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;

import java.time.Duration;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class AuthLimboManager {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    public static final NamespacedKey LIMBO_FLY_GRANT_KEY = new NamespacedKey("mappleauth", "limbo_fly_grant");
    public static final NamespacedKey LIMBO_BREAK_SPEED_KEY = new NamespacedKey("mappleauth", "limbo_no_block_break");
    public static final NamespacedKey LIMBO_INTERACT_RANGE_KEY = new NamespacedKey("mappleauth", "limbo_no_block_interact");

    public record MovementSnapshot(
            boolean previousAllowFlight,
            boolean previousFlying,
            float savedFallDistance,
            Location returnLocationIfHeldAtSpawn
    ) {
    }

    private final MappleAuth plugin;
    private final Set<UUID> unauthenticatedPlayers = ConcurrentHashMap.newKeySet();
    private final Set<UUID> awaitingBridgePlayers = ConcurrentHashMap.newKeySet();
    private final Set<UUID> hideInventoryPlayers = ConcurrentHashMap.newKeySet();
    private final Map<UUID, MovementSnapshot> movementSnapshots = new ConcurrentHashMap<>();
    private final Map<UUID, ScheduledTask> timeoutTasks = new ConcurrentHashMap<>();
    private final Map<UUID, ScheduledTask> reminderTasks = new ConcurrentHashMap<>();
    private final UsernameLockoutGuard passwordLockoutGuard = new UsernameLockoutGuard();

    public AuthLimboManager(MappleAuth plugin) {
        this.plugin = plugin;
    }

    public boolean isUnauthenticated(UUID uuid) {
        return unauthenticatedPlayers.contains(uuid) || awaitingBridgePlayers.contains(uuid);
    }

    public boolean shouldHideInventory(UUID uuid) {
        return isUnauthenticated(uuid) && hideInventoryPlayers.contains(uuid);
    }

    public void beginBridgeHold(UUID uuid) {
        awaitingBridgePlayers.add(uuid);
    }

    public void endBridgeHold(UUID uuid) {
        awaitingBridgePlayers.remove(uuid);
    }

    public UsernameLockoutGuard getPasswordLockoutGuard() {
        return passwordLockoutGuard;
    }

    public boolean isUsernameLocked(String username) {
        return passwordLockoutGuard.isLocked(username);
    }

    public long getRemainingLockoutSeconds(String username) {
        return passwordLockoutGuard.getRemainingLockoutSeconds(username);
    }

    public void clearFailedAttempts(String username) {
        passwordLockoutGuard.clearSuccess(username);
    }

    public void putInLimbo(Player player, boolean isRegistered) {
        boolean defaultHide = !plugin.isProxyBridgeMode();
        boolean hideInventory = plugin.getConfig().getBoolean("settings.cracked.hide-inventory", defaultHide);
        putInLimbo(player, isRegistered, hideInventory);
    }

    public void putInLimbo(Player player, boolean isRegistered, boolean hideInventory) {
        UUID uuid = player.getUniqueId();
        awaitingBridgePlayers.remove(uuid);
        unauthenticatedPlayers.add(uuid);

        // Clean any crash-leftover Limbo flight marker BEFORE capturing true pre-Limbo capabilities.
        clearStaleLimboFlight(player, LIMBO_FLY_GRANT_KEY);
        if (!movementSnapshots.containsKey(uuid)) {
            PluginConfig cfg = plugin.getPlatformAdapter() != null ? plugin.getPlatformAdapter().getConfig() : null;
            boolean bridgeMode = plugin.isProxyBridgeMode();
            Location returnLocation = null;
            Location parkTarget = null;
            if (JoinSpawnPolicy.resolveMode(cfg, bridgeMode) != JoinSpawnPolicy.JoinSpawnMode.NONE
                    && JoinSpawnPolicy.resolveScope(cfg, bridgeMode) == JoinSpawnPolicy.JoinSpawnScope.UNAUTHENTICATED_ONLY) {
                parkTarget = JoinSpawnPolicy.resolveTargetLocation(cfg, bridgeMode, player.getWorld());
                if (parkTarget != null) {
                    returnLocation = player.getLocation().clone();
                }
            }
            MovementSnapshot snap = applyTemporaryFlightHold(player, LIMBO_FLY_GRANT_KEY, returnLocation);
            movementSnapshots.put(uuid, snap);
            if (parkTarget != null) {
                player.teleport(parkTarget);
            }
        }

        if (hideInventory) {
            hideInventoryPlayers.add(uuid);
            if (plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().hideClientInventory(player);
                SchedulerUtil.runEntityDelayed(plugin, player, () -> {
                    if (shouldHideInventory(uuid) && player.isOnline() && plugin.getProtocolListener() != null) {
                        plugin.getProtocolListener().hideClientInventory(player);
                    }
                }, 1L);
            }
        } else {
            hideInventoryPlayers.remove(uuid);
        }

        // Beri efek Blindness, Slowness, dan proteksi prediksi break/place block client-side
        applyTemporaryBlockRestrictions(player);
        player.addPotionEffect(new PotionEffect(PotionEffectType.BLINDNESS, PotionEffect.INFINITE_DURATION, 0, false, false));
        player.addPotionEffect(new PotionEffect(PotionEffectType.SLOWNESS, PotionEffect.INFINITE_DURATION, 5, false, false));

        // Initial limbo message & Title/Subtitle
        if (isRegistered) {
            PaperChatUI.sendHeader(player, "MAPPLEAUTH", "ACCOUNT AUTHENTICATION");
            PaperChatUI.sendItem(player, "Status", "<yellow>CRACK</yellow>");
            PaperChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/login <password></b></yellow> to play.</white>");
            PaperChatUI.sendFooter(player);
        } else {
            PaperChatUI.sendHeader(player, "MAPPLEAUTH", "NEW REGISTRATION");
            PaperChatUI.sendItem(player, "Status", "<yellow>CRACK</yellow>");
            PaperChatUI.sendItem(player, "Instructions", "<white>Type <yellow><b>/register <password> <confirmPassword></b></yellow> to register.</white>");
            PaperChatUI.sendFooter(player);
        }
        sendLimboTitle(player, isRegistered);

        // Timeout timer (auto-kick, default 250s)
        int timeoutSec = Math.max(10, plugin.getConfig().getInt("settings.cracked.timeout-seconds", 250));
        ScheduledTask timeoutTask = SchedulerUtil.runEntityDelayed(plugin, player, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                if (plugin.getActivityLogService() != null) {
                    boolean isSjb = plugin.getBedrockSyncService() != null
                            && plugin.getBedrockSyncService().isActiveLinkedBedrock(uuid);
                    String ip = player.getAddress() != null && player.getAddress().getAddress() != null
                            ? player.getAddress().getAddress().getHostAddress() : null;
                    plugin.getActivityLogService().markSkipQuitLogout(uuid);
                    plugin.getActivityLogService().log(
                            isSjb ? ActivityEventType.SJB_AUTH_TIMEOUT : ActivityEventType.AUTH_TIMEOUT,
                            uuid,
                            player.getName(),
                            null,
                            null,
                            ip,
                            "Limbo timeout"
                    );
                }
                String kickMsg = plugin.getConfig().getString("messages.timeout-kick",
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<gray>Authentication timed out (" + timeoutSec + " seconds).</gray><newline>" +
                    "<white>Please reconnect and log in promptly.</white>")
                        .replace("{timeout}", String.valueOf(timeoutSec));
                player.kick(MM.deserialize(kickMsg));
            }
        }, timeoutSec * 20L);
        if (timeoutTask != null) {
            timeoutTasks.put(uuid, timeoutTask);
        }

        // Reminder timer repeating every 10s
        ScheduledTask reminderTask = SchedulerUtil.runEntityTimer(plugin, player, () -> {
            if (isUnauthenticated(uuid) && player.isOnline()) {
                if (isRegistered) {
                    PaperChatUI.sendWarning(player, "Please log in using: <yellow><b>/login <password></b></yellow>");
                } else {
                    PaperChatUI.sendWarning(player, "Please register using: <yellow><b>/register <password> <confirmPassword></b></yellow>");
                }
                sendLimboTitle(player, isRegistered);
                player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 0.8f, 1.0f);
            }
        }, 200L, 200L);
        if (reminderTask != null) {
            reminderTasks.put(uuid, reminderTask);
        }
    }

    public void releaseFromLimbo(Player player) {
        UUID uuid = player.getUniqueId();
        awaitingBridgePlayers.remove(uuid);
        unauthenticatedPlayers.remove(uuid);
        boolean wasInventoryHidden = hideInventoryPlayers.remove(uuid);
        passwordLockoutGuard.clearSuccess(player.getName());

        SchedulerUtil.cancel(timeoutTasks.remove(uuid));
        SchedulerUtil.cancel(reminderTasks.remove(uuid));

        MovementSnapshot snapshot = movementSnapshots.remove(uuid);
        restoreMovementSnapshot(player, LIMBO_FLY_GRANT_KEY, snapshot);
        removeLimboAttributeModifiers(player);

        player.clearTitle();
        if (Bukkit.getServer() != null) {
            player.removePotionEffect(PotionEffectType.BLINDNESS);
            player.removePotionEffect(PotionEffectType.SLOWNESS);
        }
        // Always resync client inventory on Limbo exit so client-predicted item drops/placements are wiped cleanly
        player.updateInventory();
    }

    private void sendLimboTitle(Player player, boolean isRegistered) {
        boolean bedrock = plugin.isBedrockPlayer(player.getUniqueId());
        String rawText = isRegistered ? "LOGIN REQUIRED" : "REGISTER REQUIRED";
        String title = bedrock
                ? "<gold><b>" + rawText + "</b></gold>"
                : "<gradient:#f5af19:#e17055><b>" + rawText + "</b></gradient>";
        String subtitle = isRegistered
                ? "<gray>Type <yellow><b>/login <password></b></yellow> to play</gray>"
                : "<gray>Type <yellow><b>/register <password> <confirm></b></yellow> to play</gray>";
        Title.Times times = Title.Times.times(Duration.ofMillis(300), Duration.ofSeconds(12), Duration.ofMillis(500));
        player.showTitle(Title.title(MM.deserialize(title), MM.deserialize(subtitle), times));
    }

    public UsernameLockoutGuard.FailureOutcome recordFailedAttempt(Player player, String ip) {
        int maxAttempts = plugin.getConfig().getInt(
                "settings.cracked.max-failed-attempts",
                UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS
        );
        UsernameLockoutGuard.FailureOutcome outcome = passwordLockoutGuard.recordFailure(player.getName(), maxAttempts);
        if (outcome.triggeredKick()) {
            String lockText = DurationParser.formatDuration(outcome.lockDurationSeconds());
            SchedulerUtil.runEntity(plugin, player, () -> player.kick(MM.deserialize(
                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                "<red>Too many incorrect password attempts (" + outcome.attemptsInCycle() + "/" + outcome.maxAttempts() + ").</red><newline>" +
                "<gray>Locked for <yellow>" + lockText + "</yellow>. Please try again later.</gray>"
            )));
        }
        return outcome;
    }

    public static boolean isStaleLimboEffect(PotionEffect effect) {
        if (effect == null) {
            return false;
        }
        PotionEffectType type = effect.getType();
        if (!PotionEffectType.BLINDNESS.equals(type) && !PotionEffectType.SLOWNESS.equals(type)) {
            return false;
        }
        return isStaleLimboEffect(type.getKey().getKey(), effect.getDuration());
    }

    static boolean isStaleLimboEffect(String effectKey, int duration) {
        if (effectKey == null) {
            return false;
        }
        boolean isLimboType = "blindness".equalsIgnoreCase(effectKey)
                || "slowness".equalsIgnoreCase(effectKey)
                || "minecraft:blindness".equalsIgnoreCase(effectKey)
                || "minecraft:slowness".equalsIgnoreCase(effectKey);
        return isLimboType && duration == PotionEffect.INFINITE_DURATION;
    }

    public static MovementSnapshot applyTemporaryFlightHold(
            Player player,
            NamespacedKey flyGrantKey,
            Location returnLocationIfHeldAtSpawn
    ) {
        boolean prevAllowFlight = player.getAllowFlight();
        boolean prevFlying = player.isFlying();
        float savedFallDistance = player.getFallDistance();

        if (!prevAllowFlight) {
            player.setAllowFlight(true);
            player.getPersistentDataContainer().set(flyGrantKey, PersistentDataType.BYTE, (byte) 1);
        }
        return new MovementSnapshot(prevAllowFlight, prevFlying, savedFallDistance, returnLocationIfHeldAtSpawn);
    }

    public static void restoreMovementSnapshot(Player player, NamespacedKey flyGrantKey, MovementSnapshot snapshot) {
        if (player == null) {
            return;
        }
        PersistentDataContainer pdc = player.getPersistentDataContainer();
        pdc.remove(flyGrantKey);

        if (snapshot == null) {
            clearStaleLimboFlight(player, flyGrantKey);
            return;
        }

        if (!snapshot.previousAllowFlight()) {
            player.setFlying(false);
            player.setAllowFlight(false);
        } else {
            player.setAllowFlight(true);
            player.setFlying(snapshot.previousFlying());
        }

        Location returnLoc = snapshot.returnLocationIfHeldAtSpawn();
        if (returnLoc != null && returnLoc.getWorld() != null) {
            player.teleport(returnLoc);
        }
        player.setFallDistance(snapshot.savedFallDistance());
    }

    public static void clearStaleLimboFlight(Player player, NamespacedKey flyGrantKey) {
        if (player == null) {
            return;
        }
        PersistentDataContainer pdc = player.getPersistentDataContainer();
        if (pdc.has(flyGrantKey, PersistentDataType.BYTE)) {
            pdc.remove(flyGrantKey);
            player.setFlying(false);
            player.setAllowFlight(false);
        }
    }

    public static void applyTemporaryBlockRestrictions(Player player) {
        if (player == null || Bukkit.getServer() == null) {
            return;
        }
        applyZeroScalarModifier(player.getAttribute(Attribute.BLOCK_BREAK_SPEED), LIMBO_BREAK_SPEED_KEY);
        applyZeroScalarModifier(player.getAttribute(Attribute.BLOCK_INTERACTION_RANGE), LIMBO_INTERACT_RANGE_KEY);
    }

    public static void removeLimboAttributeModifiers(Player player) {
        if (player == null || Bukkit.getServer() == null) {
            return;
        }
        removeAttributeModifier(player.getAttribute(Attribute.BLOCK_BREAK_SPEED), LIMBO_BREAK_SPEED_KEY);
        removeAttributeModifier(player.getAttribute(Attribute.BLOCK_INTERACTION_RANGE), LIMBO_INTERACT_RANGE_KEY);
    }

    static void applyZeroScalarModifier(AttributeInstance inst, NamespacedKey key) {
        if (inst == null || key == null) {
            return;
        }
        if (inst.getModifier(key) == null) {
            inst.addTransientModifier(new AttributeModifier(key, -1.0, AttributeModifier.Operation.MULTIPLY_SCALAR_1));
        }
    }

    static void removeAttributeModifier(AttributeInstance inst, NamespacedKey key) {
        if (inst != null && key != null) {
            inst.removeModifier(key);
        }
    }

    public static void clearStaleLimboState(Player player) {
        clearStaleLimboEffects(player);
        clearStaleLimboFlight(player, LIMBO_FLY_GRANT_KEY);
        removeLimboAttributeModifiers(player);
    }

    /**
     * Removes any leftover infinite Limbo Blindness/Slowness effects persisted in playerdata
     * (e.g. from an unexpected disconnect in Limbo) without touching normal timed survival potions.
     */
    public static void clearStaleLimboEffects(Player player) {
        if (player == null) {
            return;
        }
        if (isStaleLimboEffect(player.getPotionEffect(PotionEffectType.BLINDNESS))) {
            player.removePotionEffect(PotionEffectType.BLINDNESS);
        }
        if (isStaleLimboEffect(player.getPotionEffect(PotionEffectType.SLOWNESS))) {
            player.removePotionEffect(PotionEffectType.SLOWNESS);
        }
    }

    public void cleanup(Player player) {
        if (player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        MovementSnapshot snap = movementSnapshots.remove(uuid);
        restoreMovementSnapshot(player, LIMBO_FLY_GRANT_KEY, snap);
        clearStaleLimboEffects(player);
        removeLimboAttributeModifiers(player);
        cleanup(uuid);
    }

    public void releaseAllOnShutdown() {
        for (Player online : Bukkit.getOnlinePlayers()) {
            UUID uuid = online.getUniqueId();
            MovementSnapshot snap = movementSnapshots.remove(uuid);
            if (snap != null || online.getPersistentDataContainer().has(LIMBO_FLY_GRANT_KEY, PersistentDataType.BYTE)) {
                restoreMovementSnapshot(online, LIMBO_FLY_GRANT_KEY, snap);
                clearStaleLimboEffects(online);
            }
            removeLimboAttributeModifiers(online);
            SchedulerUtil.cancel(timeoutTasks.remove(uuid));
            SchedulerUtil.cancel(reminderTasks.remove(uuid));
        }
    }

    public void cleanup(UUID uuid) {
        awaitingBridgePlayers.remove(uuid);
        unauthenticatedPlayers.remove(uuid);
        hideInventoryPlayers.remove(uuid);
        movementSnapshots.remove(uuid);
        passwordLockoutGuard.pruneExpired();
        SchedulerUtil.cancel(timeoutTasks.remove(uuid));
        SchedulerUtil.cancel(reminderTasks.remove(uuid));
    }
}

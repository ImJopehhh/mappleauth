package net.mappleproject.mappleauth.limbo;

import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.DurationParser;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;

import java.time.Duration;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class AuthLimboManager {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final Set<UUID> unauthenticatedPlayers = ConcurrentHashMap.newKeySet();
    private final Set<UUID> awaitingBridgePlayers = ConcurrentHashMap.newKeySet();
    private final Set<UUID> hideInventoryPlayers = ConcurrentHashMap.newKeySet();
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

        // Beri efek Blindness dan Slowness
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

        player.clearTitle();
        player.removePotionEffect(PotionEffectType.BLINDNESS);
        player.removePotionEffect(PotionEffectType.SLOWNESS);
        if (wasInventoryHidden) {
            player.updateInventory();
        }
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

    public void cleanup(UUID uuid) {
        awaitingBridgePlayers.remove(uuid);
        unauthenticatedPlayers.remove(uuid);
        hideInventoryPlayers.remove(uuid);
        passwordLockoutGuard.pruneExpired();
        SchedulerUtil.cancel(timeoutTasks.remove(uuid));
        SchedulerUtil.cancel(reminderTasks.remove(uuid));
    }
}

package net.mappleproject.mappleauth.paper;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.AuthSessionGateway;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.service.UsernameLockoutGuard;
import net.mappleproject.mappleauth.util.PaperAuthWelcomeUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.entity.Player;

import java.util.UUID;

public class PaperAuthSessionGateway implements AuthSessionGateway {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final MappleAuth plugin;
    private final AuthLimboManager limboManager;

    public PaperAuthSessionGateway(MappleAuth plugin, AuthLimboManager limboManager) {
        this.plugin = plugin;
        this.limboManager = limboManager;
    }

    @Override
    public boolean isUnauthenticated(UUID uuid) {
        return limboManager.isUnauthenticated(uuid);
    }

    @Override
    public boolean isUsernameLocked(String username) {
        return limboManager.isUsernameLocked(username);
    }

    @Override
    public long getRemainingLockoutSeconds(String username) {
        return limboManager.getRemainingLockoutSeconds(username);
    }

    @Override
    public UsernameLockoutGuard.FailureOutcome recordFailedAttempt(PlatformPlayer platformPlayer, String ip) {
        Player player = resolvePlayer(platformPlayer);
        if (player == null) {
            int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", UsernameLockoutGuard.DEFAULT_MAX_ATTEMPTS);
            return new UsernameLockoutGuard.FailureOutcome(1, Math.max(1, maxAttempts), false, 0L);
        }
        UsernameLockoutGuard.FailureOutcome outcome = limboManager.recordFailedAttempt(player, ip);
        if (!outcome.triggeredKick()) {
            SchedulerUtil.runEntity(plugin, player, () ->
                    player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1.0f, 0.8f));
        }
        return outcome;
    }

    @Override
    public void clearFailedAttempts(String username) {
        limboManager.clearFailedAttempts(username);
    }

    @Override
    public void onAuthSuccess(PlatformPlayer platformPlayer, String ip, boolean registration) {
        if (plugin.getAltDetectionService() != null) {
            plugin.getAltDetectionService().trackJoin(platformPlayer, ip);
        }
        Player player = resolvePlayer(platformPlayer);
        if (player == null) {
            return;
        }
        SchedulerUtil.runEntity(plugin, player, () -> {
            limboManager.releaseFromLimbo(player);
            if (registration) {
                PaperAuthWelcomeUI.showCrackedRegisterWelcome(player);
            } else {
                PaperAuthWelcomeUI.showCrackedLoginWelcome(player);
            }
            plugin.notifyAdminIfUpdateAvailable(player);
        });
    }

    @Override
    public void onLogout(PlatformPlayer platformPlayer) {
        Player player = resolvePlayer(platformPlayer);
        if (player == null) {
            return;
        }
        SchedulerUtil.runEntity(plugin, player, () -> {
            limboManager.releaseFromLimbo(player);
            AuthLimboManager.clearStaleLimboEffects(player);
            String kickMsg = plugin.getConfig().getString("messages.logout-kick",
                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<green>You have successfully logged out from the server.</green><newline>" +
                    "<gray>Your auto-login session has been terminated.<newline>" +
                    "<white>Please reconnect to log in again.</white>");
            player.kick(MM.deserialize(kickMsg));
        });
    }

    @Override
    public void onPasswordChanged(PlatformPlayer platformPlayer) {
        Player player = resolvePlayer(platformPlayer);
        if (player != null) {
            SchedulerUtil.runEntity(plugin, player, () ->
                    player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.5f));
        }
    }

    @Override
    public boolean isSjbSession(UUID uuid) {
        return plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().isActiveLinkedBedrock(uuid);
    }

    private Player resolvePlayer(PlatformPlayer platformPlayer) {
        if (platformPlayer instanceof PaperPlatformPlayer ppp) {
            return ppp.bukkitPlayer();
        }
        return Bukkit.getPlayer(platformPlayer.getUniqueId());
    }
}

package net.mappleproject.mappleauth.paper;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.common.platform.AuthSessionGateway;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.limbo.AuthLimboManager;
import net.mappleproject.mappleauth.util.PaperChatUI;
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
    public boolean isIpLocked(String ip) {
        return limboManager.isIpLocked(ip);
    }

    @Override
    public long getRemainingLockoutSeconds(String ip) {
        return limboManager.getRemainingLockoutSeconds(ip);
    }

    @Override
    public int recordFailedAttempt(PlatformPlayer platformPlayer, String ip) {
        Player player = resolvePlayer(platformPlayer);
        if (player == null) {
            return 0;
        }
        int attempts = limboManager.recordFailedAttempt(player, ip);
        int maxAttempts = plugin.getConfig().getInt("settings.cracked.max-failed-attempts", 5);
        if (attempts < maxAttempts) {
            SchedulerUtil.runEntity(plugin, player, () ->
                    player.playSound(player.getLocation(), Sound.BLOCK_NOTE_BLOCK_BASS, 1.0f, 0.8f));
        }
        return attempts;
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
        String successMsg = registration
                ? "Registration successful! Welcome to MappleAuth."
                : "Login successful! Enjoy the game.";
        SchedulerUtil.runEntity(plugin, player, () -> {
            limboManager.releaseFromLimbo(player);
            PaperChatUI.sendSuccess(player, successMsg);
            PaperChatUI.sendInfo(player, "Auto-login session is now active.");
            player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
        });
    }

    @Override
    public void onLogout(PlatformPlayer platformPlayer) {
        Player player = resolvePlayer(platformPlayer);
        if (player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        SchedulerUtil.runEntity(plugin, player, () -> {
            limboManager.cleanup(uuid);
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

    private Player resolvePlayer(PlatformPlayer platformPlayer) {
        if (platformPlayer instanceof PaperPlatformPlayer ppp) {
            return ppp.bukkitPlayer();
        }
        return Bukkit.getPlayer(platformPlayer.getUniqueId());
    }
}

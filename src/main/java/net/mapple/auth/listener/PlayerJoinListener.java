package net.mapple.auth.listener;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.model.AccountType;
import net.mapple.auth.model.AuthPlayer;
import net.mapple.auth.protocol.LoginSession;
import net.mapple.auth.util.ChatUI;
import org.bukkit.Sound;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.*;

import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.UUID;

public class PlayerJoinListener implements Listener {

    private final MappleAuth plugin;
    private final MiniMessage miniMessage = MiniMessage.miniMessage();

    public PlayerJoinListener(MappleAuth plugin) {
        this.plugin = plugin;
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onPlayerJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        String username = player.getName();
        String ip = getPlayerIp(player);

        // 1. BEDROCK (Floodgate) Player Detection
        boolean isBedrock = plugin.getFloodgateService().isBedrockPlayer(uuid) ||
                            plugin.getFloodgateService().isFloodgateId(uuid) ||
                            plugin.getFloodgateService().isBedrockUsername(username);

        InetSocketAddress address = player.getAddress();
        LoginSession session = (address != null && plugin.getProtocolListener() != null)
                ? plugin.getProtocolListener().getSession(address) : null;

        if (isBedrock) {
            if (address != null && plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().removeSession(address);
            }
            handleBedrockJoin(player, ip);
            return;
        }

        // 2. JAVA OFFICIAL (Mojang Verified) Player Detection
        boolean isOfficialHandshake = (session != null && session.getAccountType() == AccountType.OFFICIAL);
        boolean isV4Uuid = (uuid.version() == 4);

        if (isOfficialHandshake || isV4Uuid) {
            if (address != null && plugin.getProtocolListener() != null) {
                plugin.getProtocolListener().removeSession(address);
            }
            handleOfficialJoin(player, ip);
            return;
        }

        // 3. JAVA CRACKED Player Handling
        handleCrackedJoin(player, ip, session);
        if (address != null && plugin.getProtocolListener() != null) {
            plugin.getProtocolListener().removeSession(address);
        }
    }

    private void handleBedrockJoin(Player player, String ip) {
        String xuid = plugin.getFloodgateService().getBedrockXuid(player.getUniqueId());
        Timestamp now = new Timestamp(System.currentTimeMillis());

        AuthPlayer authPlayer = new AuthPlayer(
            player.getUniqueId(),
            player.getName(),
            AccountType.BEDROCK,
            null,
            false,
            xuid,
            null,
            now,
            now,
            ip
        );
        plugin.getAuthRepository().saveOrUpdate(authPlayer);

        plugin.getServer().getScheduler().runTask(plugin, () -> {
            showBedrockWelcome(player);
        });
    }

    private void handleOfficialJoin(Player player, String ip) {
        Timestamp now = new Timestamp(System.currentTimeMillis());
        AuthPlayer authPlayer = new AuthPlayer(
            player.getUniqueId(),
            player.getName(),
            AccountType.OFFICIAL,
            null,
            true, // isOfficialLocked
            null,
            null,
            now,
            now,
            ip
        );
        plugin.getAuthRepository().saveOrUpdate(authPlayer);

        plugin.getServer().getScheduler().runTask(plugin, () -> {
            showOfficialWelcome(player);
        });
    }

    private void handleCrackedJoin(Player player, String ip, LoginSession session) {
        boolean isFlaggedCrackedUsingOfficial = session != null && session.isFlaggedCrackedUsingOfficial();

        // Cek status registrasi dan sesi auto-login (3 jam pada IP yang sama)
        plugin.getAuthRepository().findByUuid(player.getUniqueId()).thenAccept(optPlayer -> {
            boolean isRegistered = optPlayer.isPresent() && optPlayer.get().isRegistered();
            boolean hasActiveSession = optPlayer.isPresent() && optPlayer.get().isSessionActive(ip);

            // Tampilkan Dialog ToS HANYA jika akun belum pernah terdaftar di database DAN username terbukti official
            if (!isRegistered && isFlaggedCrackedUsingOfficial && plugin.getConfig().getBoolean("settings.enable-tos-dialog", true)) {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    plugin.getDialogRenderer().showTosWarningDialog(player);
                });
            }

            plugin.getServer().getScheduler().runTask(plugin, () -> {
                if (hasActiveSession) {
                    // Auto-login aktif!
                    showSessionRestoredWelcome(player);
                } else {
                    // Masukkan ke limbo (freeze + godmode + blind)
                    plugin.getLimboManager().putInLimbo(player, isRegistered);
                }
            });
        });
    }

    private void showBedrockWelcome(Player player) {
        Title.Times times = Title.Times.times(Duration.ofSeconds(1), Duration.ofSeconds(4), Duration.ofSeconds(1));
        Component title = miniMessage.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient>");
        Component sub = miniMessage.deserialize("<gray>Status: <green><b>BEDROCK (Xbox Live Verified)</b></green></gray>");
        player.showTitle(Title.title(title, sub, times));
        player.playSound(player.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

        ChatUI.sendHeader(player, "MAPPLEAUTH", "AUTENTIKASI BERHASIL");
        ChatUI.sendItem(player, "Tipe Akun", "<green><b>BEDROCK EDITION</b></green>");
        ChatUI.sendItem(player, "Otentikasi", "<white>Xbox Live (Auto-Login)</white>");
        ChatUI.sendItem(player, "Sinkronisasi", "<gray>Ketik <yellow><b>/sync " + player.getName().replace(".", "") + "</b></yellow> jika ingin sinkron ke Java.</gray>");
        ChatUI.sendFooter(player);
    }

    private void showOfficialWelcome(Player player) {
        Title.Times times = Title.Times.times(Duration.ofSeconds(1), Duration.ofSeconds(4), Duration.ofSeconds(1));
        Component title = miniMessage.deserialize("<gradient:#f5af19:#e17055><b>AUTHENTICATED</b></gradient>");
        Component sub = miniMessage.deserialize("<gray>Status: <gold><b>OFFICIAL (Mojang Verified)</b></gold></gray>");
        player.showTitle(Title.title(title, sub, times));
        player.playSound(player.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

        ChatUI.sendHeader(player, "MAPPLEAUTH", "AUTENTIKASI RESMI");
        ChatUI.sendItem(player, "Tipe Akun", "<gold><b>OFFICIAL (Akun Resmi Microsoft)</b></gold>");
        ChatUI.sendItem(player, "Otentikasi", "<green>Terverifikasi Mojang / Microsoft</green>");
        ChatUI.sendItem(player, "UUID", "<yellow>" + player.getUniqueId() + "</yellow>");
        ChatUI.sendFooter(player);
    }

    private void showSessionRestoredWelcome(Player player) {
        Title.Times times = Title.Times.times(Duration.ofSeconds(1), Duration.ofSeconds(3), Duration.ofSeconds(1));
        Component title = miniMessage.deserialize("<gradient:#f5af19:#e17055><b>AUTO-LOGIN</b></gradient>");
        Component sub = miniMessage.deserialize("<gray>Sesi Aktif: <green><b>IP Terverifikasi</b></green></gray>");
        player.showTitle(Title.title(title, sub, times));
        player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);

        ChatUI.sendHeader(player, "MAPPLEAUTH", "SESI AUTO-LOGIN");
        ChatUI.sendItem(player, "Status", "<green>Login Otomatis Berhasil</green>");
        ChatUI.sendItem(player, "Masa Sesi", "<white>Maksimal 3 Jam (IP yang sama)</white>");
        ChatUI.sendItem(player, "Keamanan", "<gray>Ketik <yellow><b>/logout</b></yellow> untuk mencabut sesi saat selesai bermain.</gray>");
        ChatUI.sendFooter(player);
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerMove(PlayerMoveEvent event) {
        if (plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            if (event.hasChangedBlock()) {
                event.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerChat(AsyncChatEvent event) {
        if (plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
            ChatUI.sendError(event.getPlayer(), "Harap selesaikan dialog peringatan sebelum mengetik di chat!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerCommand(PlayerCommandPreprocessEvent event) {
        if (plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
            ChatUI.sendError(event.getPlayer(), "Harap selesaikan dialog peringatan sebelum menggunakan perintah!");
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlayerInteract(PlayerInteractEvent event) {
        if (plugin.getDialogRenderer().isPendingTos(event.getPlayer().getUniqueId())) {
            event.setCancelled(true);
        }
    }

    @EventHandler
    public void onPlayerQuit(PlayerQuitEvent event) {
        Player player = event.getPlayer();
        plugin.getDialogRenderer().removePending(player.getUniqueId());
        plugin.getLimboManager().cleanup(player.getUniqueId());
        if (plugin.getProtocolListener() != null && player.getAddress() != null) {
            plugin.getProtocolListener().removeSession(player.getAddress());
        }
    }

    private String getPlayerIp(Player player) {
        InetSocketAddress address = player.getAddress();
        if (address != null && address.getAddress() != null) {
            return address.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}

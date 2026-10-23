package net.mapple.auth.service;

import net.mapple.auth.MappleAuth;
import net.mapple.auth.database.BedrockSyncRepository;
import net.mapple.auth.floodgate.FloodgateService;
import net.mapple.auth.util.ChatUI;
import org.bukkit.Sound;
import org.bukkit.entity.Player;

import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;

public class BedrockSyncService {

    private final MappleAuth plugin;
    private final BedrockSyncRepository syncRepository;
    private final FloodgateService floodgateService;

    public BedrockSyncService(MappleAuth plugin, BedrockSyncRepository syncRepository, FloodgateService floodgateService) {
        this.plugin = plugin;
        this.syncRepository = syncRepository;
        this.floodgateService = floodgateService;
    }

    public CompletableFuture<Void> initiateBedrockSync(Player bedrockPlayer, String targetJavaUsername) {
        UUID bedrockUuid = bedrockPlayer.getUniqueId();
        String bedrockName = bedrockPlayer.getName();

        boolean isBedrock = floodgateService.isBedrockPlayer(bedrockUuid) || floodgateService.isBedrockUsername(bedrockName);
        if (!isBedrock) {
            ChatUI.sendError(bedrockPlayer, "Perintah ini hanya dapat dimulai oleh pemain Bedrock Edition!");
            return CompletableFuture.completedFuture(null);
        }

        // Generate 6 digit numeric code
        int code = ThreadLocalRandom.current().nextInt(100000, 999999);
        String token = String.valueOf(code);
        long expiresAt = System.currentTimeMillis() + (5 * 60 * 1000L); // 5 menit

        return syncRepository.createSyncToken(token, bedrockUuid, "BEDROCK", expiresAt).thenRun(() -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                ChatUI.sendHeader(bedrockPlayer, "MAPPLEAUTH", "SINKRONISASI AKUN");
                ChatUI.sendItem(bedrockPlayer, "Status", "<yellow>Token Dibuat</yellow>");
                ChatUI.sendItem(bedrockPlayer, "Kode Token", "<gold><b>" + token + "</b></gold>");
                ChatUI.sendItem(bedrockPlayer, "Berlaku", "<white>5 Menit</white>");
                ChatUI.sendItem(bedrockPlayer, "Target Java", "<yellow>" + targetJavaUsername + "</yellow>");
                ChatUI.sendItem(bedrockPlayer, "Instruksi", "<white>Masuk ke akun Java Anda dan ketik: <yellow><b>/sync " + token + "</b></yellow></white>");
                ChatUI.sendFooter(bedrockPlayer);

                bedrockPlayer.playSound(bedrockPlayer.getLocation(), Sound.BLOCK_NOTE_BLOCK_BELL, 1.0f, 1.0f);
            });
        });
    }

    public CompletableFuture<Boolean> confirmJavaSync(Player javaPlayer, String token) {
        UUID javaUuid = javaPlayer.getUniqueId();
        String javaName = javaPlayer.getName();

        return syncRepository.findSyncToken(token).thenCompose(optToken -> {
            if (optToken.isEmpty() || optToken.get().isExpired()) {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    ChatUI.sendError(javaPlayer, "Kode token sinkronisasi tidak valid atau sudah kedaluwarsa!");
                });
                return CompletableFuture.completedFuture(false);
            }

            BedrockSyncRepository.SyncToken syncToken = optToken.get();
            UUID initiatorUuid = syncToken.initiatorUuid();

            Player initiatorOnline = plugin.getServer().getPlayer(initiatorUuid);
            String bedrockName = initiatorOnline != null ? initiatorOnline.getName() : floodgateService.getBedrockUsername(initiatorUuid);
            if (bedrockName == null) {
                bedrockName = "BedrockPlayer";
            }

            String bedrockXuid = floodgateService.getBedrockXuid(initiatorUuid);
            if (bedrockXuid == null) {
                bedrockXuid = initiatorUuid.toString();
            }

            final String finalBedrockName = bedrockName;
            final String finalBedrockXuid = bedrockXuid;

            return syncRepository.linkAccounts(javaUuid, finalBedrockXuid, finalBedrockName)
                .thenCompose(v -> syncRepository.deleteSyncToken(token))
                .thenApply(v -> {
                    plugin.getServer().getScheduler().runTask(plugin, () -> {
                        ChatUI.sendHeader(javaPlayer, "MAPPLEAUTH", "SINKRONISASI BERHASIL");
                        ChatUI.sendItem(javaPlayer, "Akun Java", "<yellow>" + javaName + "</yellow>");
                        ChatUI.sendItem(javaPlayer, "Akun Bedrock", "<yellow>" + finalBedrockName + "</yellow>");
                        ChatUI.sendItem(javaPlayer, "Status", "<green>Tersinkronisasi!</green>");
                        ChatUI.sendItem(javaPlayer, "Info", "<white>Mulai sekarang Anda dapat melanjutkan progress akun Java ini dari Bedrock!</white>");
                        ChatUI.sendFooter(javaPlayer);
                        javaPlayer.playSound(javaPlayer.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

                        if (initiatorOnline != null && initiatorOnline.isOnline()) {
                            ChatUI.sendHeader(initiatorOnline, "MAPPLEAUTH", "SINKRONISASI BERHASIL");
                            ChatUI.sendItem(initiatorOnline, "Akun Java", "<yellow>" + javaName + "</yellow>");
                            ChatUI.sendItem(initiatorOnline, "Akun Bedrock", "<yellow>" + finalBedrockName + "</yellow>");
                            ChatUI.sendItem(initiatorOnline, "Status", "<green>Tersinkronisasi!</green>");
                            ChatUI.sendFooter(initiatorOnline);
                            initiatorOnline.playSound(initiatorOnline.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);
                        }
                    });
                    return true;
                });
        });
    }

    public CompletableFuture<Boolean> unlinkJavaAccount(Player player) {
        return syncRepository.unlinkAccount(player.getUniqueId()).thenApply(success -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                if (success) {
                    ChatUI.sendSuccess(player, "Tautan akun Bedrock berhasil diputuskan dari akun Java Anda.");
                } else {
                    ChatUI.sendError(player, "Akun Anda tidak memiliki tautan Bedrock yang aktif.");
                }
            });
            return success;
        });
    }

    public CompletableFuture<Void> showSyncInfo(Player player) {
        return syncRepository.findLinkByJavaUuid(player.getUniqueId()).thenAccept(optLink -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                ChatUI.sendHeader(player, "MAPPLEAUTH", "INFORMASI SINKRONISASI");
                if (optLink.isPresent()) {
                    BedrockSyncRepository.BedrockLink link = optLink.get();
                    ChatUI.sendItem(player, "Status", "<green>Tersinkronisasi</green>");
                    ChatUI.sendItem(player, "Akun Bedrock", "<yellow>" + link.bedrockName() + "</yellow>");
                    ChatUI.sendItem(player, "XUID Bedrock", "<gray>" + link.bedrockXuid() + "</gray>");
                    ChatUI.sendItem(player, "Perintah", "<white>Ketik <yellow><b>/sync unlink</b></yellow> untuk memutuskan tautan.</white>");
                } else {
                    ChatUI.sendItem(player, "Status", "<red>Belum Tersinkronisasi</red>");
                    ChatUI.sendItem(player, "Bantuan", "<white>Gunakan Bedrock Anda dan ketik <yellow><b>/sync " + player.getName() + "</b></yellow></white>");
                }
                ChatUI.sendFooter(player);
            });
        });
    }
}

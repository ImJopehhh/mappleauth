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
            ChatUI.sendError(bedrockPlayer, "This command can only be initiated by Bedrock Edition players!");
            return CompletableFuture.completedFuture(null);
        }

        // Generate 6 digit numeric code
        int code = ThreadLocalRandom.current().nextInt(100000, 999999);
        String token = String.valueOf(code);
        long expiresAt = System.currentTimeMillis() + (5 * 60 * 1000L); // 5 minutes

        return syncRepository.createSyncToken(token, bedrockUuid, "BEDROCK", expiresAt).thenRun(() -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                ChatUI.sendHeader(bedrockPlayer, "MAPPLEAUTH", "ACCOUNT LINKING");
                ChatUI.sendItem(bedrockPlayer, "Status", "<yellow>Token Generated</yellow>");
                ChatUI.sendItem(bedrockPlayer, "Token Code", "<gold><b>" + token + "</b></gold>");
                ChatUI.sendItem(bedrockPlayer, "Validity", "<white>5 Minutes</white>");
                ChatUI.sendItem(bedrockPlayer, "Java Target", "<yellow>" + targetJavaUsername + "</yellow>");
                ChatUI.sendItem(bedrockPlayer, "Instructions", "<white>Log in to your Java account and type: <yellow><b>/sync " + token + "</b></yellow></white>");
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
                    ChatUI.sendError(javaPlayer, "Sync token code is invalid or has expired!");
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
                        ChatUI.sendHeader(javaPlayer, "MAPPLEAUTH", "LINKING SUCCESSFUL");
                        ChatUI.sendItem(javaPlayer, "Java Account", "<yellow>" + javaName + "</yellow>");
                        ChatUI.sendItem(javaPlayer, "Bedrock Account", "<yellow>" + finalBedrockName + "</yellow>");
                        ChatUI.sendItem(javaPlayer, "Status", "<green>Synchronized!</green>");
                        ChatUI.sendItem(javaPlayer, "Info", "<white>You can now continue your Java account progression from Bedrock!</white>");
                        ChatUI.sendFooter(javaPlayer);
                        javaPlayer.playSound(javaPlayer.getLocation(), Sound.UI_TOAST_CHALLENGE_COMPLETE, 1.0f, 1.2f);

                        if (initiatorOnline != null && initiatorOnline.isOnline()) {
                            ChatUI.sendHeader(initiatorOnline, "MAPPLEAUTH", "LINKING SUCCESSFUL");
                            ChatUI.sendItem(initiatorOnline, "Java Account", "<yellow>" + javaName + "</yellow>");
                            ChatUI.sendItem(initiatorOnline, "Bedrock Account", "<yellow>" + finalBedrockName + "</yellow>");
                            ChatUI.sendItem(initiatorOnline, "Status", "<green>Synchronized!</green>");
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
                    ChatUI.sendSuccess(player, "Bedrock account link has been successfully removed from your Java account.");
                } else {
                    ChatUI.sendError(player, "Your account does not have an active Bedrock link.");
                }
            });
            return success;
        });
    }

    public CompletableFuture<Void> showSyncInfo(Player player) {
        return syncRepository.findLinkByJavaUuid(player.getUniqueId()).thenAccept(optLink -> {
            plugin.getServer().getScheduler().runTask(plugin, () -> {
                ChatUI.sendHeader(player, "MAPPLEAUTH", "ACCOUNT LINK INFO");
                if (optLink.isPresent()) {
                    BedrockSyncRepository.BedrockLink link = optLink.get();
                    ChatUI.sendItem(player, "Status", "<green>Linked</green>");
                    ChatUI.sendItem(player, "Bedrock Account", "<yellow>" + link.bedrockName() + "</yellow>");
                    ChatUI.sendItem(player, "Bedrock XUID", "<gray>" + link.bedrockXuid() + "</gray>");
                    ChatUI.sendItem(player, "Command", "<white>Type <yellow><b>/sync unlink</b></yellow> to disconnect this link.</white>");
                } else {
                    ChatUI.sendItem(player, "Status", "<red>Not Linked</red>");
                    ChatUI.sendItem(player, "Help", "<white>Log in with Bedrock and type <yellow><b>/sync " + player.getName() + "</b></yellow></white>");
                }
                ChatUI.sendFooter(player);
            });
        });
    }
}

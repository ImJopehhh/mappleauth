package net.mappleproject.mappleauth.floodgate;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import org.geysermc.floodgate.api.handshake.HandshakeData;
import org.geysermc.floodgate.api.handshake.HandshakeHandler;
import org.geysermc.floodgate.util.BedrockData;
import org.geysermc.floodgate.util.LinkedPlayer;

import java.util.Optional;
import java.util.UUID;

public class BedrockHandshakeHandler implements HandshakeHandler {

    private final PlatformAdapter plugin;
    private final BedrockSyncService bedrockSyncService;
    private final AuthRepository authRepository;

    public BedrockHandshakeHandler(PlatformAdapter plugin, BedrockSyncService bedrockSyncService, AuthRepository authRepository) {
        this.plugin = plugin;
        this.bedrockSyncService = bedrockSyncService;
        this.authRepository = authRepository;
    }

    @Override
    public void handle(HandshakeData data) {
        if (!data.isFloodgatePlayer()) {
            return;
        }

        BedrockData bedrockData = data.getBedrockData();
        if (bedrockData == null) {
            return;
        }

        String xuid = bedrockData.getXuid();
        if (xuid == null || xuid.isEmpty()) {
            return;
        }

        // 1. Check whether Bedrock XUID is linked to a Java account (O(1) in-memory cache)
        Optional<BedrockLink> optLink = bedrockSyncService.getCachedLinkByXuid(xuid);
        if (optLink.isEmpty()) {
            return;
        }

        BedrockLink link = optLink.get();
        UUID javaUuid = link.javaUuid();
        String javaUsername = link.javaUsername();

        // 2. Defense-in-depth: revoke stale SJB link if an Official owner has claimed this username under a different UUID
        Optional<AuthPlayer> optByName = authRepository.findByUsername(javaUsername).join();
        if (optByName.isPresent() && BedrockSyncService.isOfficialClaimConflict(link, optByName.get())) {
            bedrockSyncService.revokeConflictingLink(link).join();
            ActivityLogService actLog = bedrockSyncService.getActivityLogService();
            if (actLog != null) {
                actLog.log(
                        ActivityEventType.SJB_AUTO_UNSYNC,
                        javaUuid,
                        javaUsername,
                        null,
                        null,
                        null,
                        "Claimed by Official"
                );
            }
            plugin.getLogger().warning("[SJB Guard] Auto-unlinked stale SJB link for Bedrock XUID " + xuid
                    + " (" + javaUsername + ", old UUID " + javaUuid + ") because Official owner ("
                    + optByName.get().getUuid() + ") claimed this username.");
            data.setDisconnectReason(serializeReason(BedrockSyncService.buildOfficialClaimKickMiniMessage(javaUsername)));
            if (data.getChannel() != null) {
                data.getChannel().close();
            }
            return;
        }

        // 3. Session Takeover guard: kick active Java session cleanly when Bedrock takes over
        plugin.getPlayer(javaUuid).ifPresent(onlineJava -> {
            if (onlineJava.isOnline()) {
                ActivityLogService actLog = bedrockSyncService.getActivityLogService();
                if (actLog != null) {
                    actLog.markSkipQuitLogout(javaUuid);
                    actLog.log(
                            ActivityEventType.SJB_SESSION_TAKEOVER,
                            javaUuid,
                            javaUsername,
                            null,
                            null,
                            onlineJava.getIp(),
                            "Bedrock took over Java"
                    );
                }
                plugin.getLogger().info("[SJB Guard] Java account " + javaUsername + " is already online. Disconnecting existing Java session for Bedrock login.");
                onlineJava.kickMiniMessage(
                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<gray>You were disconnected because your account logged in from Bedrock Edition.</gray>"
                );
            }
        });

        // 3. Verify linked Java account exists in database
        Optional<AuthPlayer> optAuthPlayer = authRepository.findByUuid(javaUuid).join();
        if (optAuthPlayer.isEmpty()) {
            plugin.getLogger().severe("[SJB Guard] Fatal: Linked Java account UUID " + javaUuid + " (" + javaUsername + ") not found in mappleauth_users!");
            data.setDisconnectReason(serializeReason("<red>Security Violation: Linked Java account was not found in the database!</red>"));
            if (data.getChannel() != null) {
                data.getChannel().close();
            }
            return;
        }

        try {
            // 4. Inject LinkedPlayer into Floodgate HandshakeData
            UUID bedrockUuid = data.getJavaUniqueId();
            String bedrockName = bedrockData.getUsername();
            LinkedPlayer linkedPlayer = LinkedPlayer.of(javaUsername, javaUuid, bedrockUuid);
            data.setLinkedPlayer(linkedPlayer);

            // 5. Register guarded SJB transition checkpoints
            bedrockSyncService.registerPendingHandshake(javaUuid, xuid, javaUsername, bedrockName, bedrockUuid);

            plugin.getLogger().info("[SJB Guard] Bedrock player " + bedrockName + " (XUID: " + xuid + ") successfully transformed to Java identity: " + javaUsername + " (" + javaUuid + ")");
        } catch (Throwable t) {
            plugin.getLogger().log(java.util.logging.Level.SEVERE, "[SJB Guard] Error transforming Bedrock player to Java identity!", t);
            data.setDisconnectReason(serializeReason("<red>Fatal Error during Bedrock to Java identity transformation. Please contact admin!</red>"));
            if (data.getChannel() != null) {
                data.getChannel().close();
            }
        }
    }

    private String serializeReason(String miniMessageText) {
        if (miniMessageText == null) {
            return "";
        }
        return miniMessageText.replace("<newline>", "\n").replaceAll("<[^>]*>", "");
    }
}

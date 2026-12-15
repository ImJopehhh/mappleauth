package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.SyncToken;
import net.mappleproject.mappleauth.floodgate.BedrockHandshakeHandler;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import org.geysermc.floodgate.api.InstanceHolder;
import org.geysermc.floodgate.api.handshake.HandshakeHandlers;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

public class BedrockSyncService {

    public record PendingSjbSession(UUID javaUuid, String xuid, String javaUsername, String bedrockUsername, UUID bedrockUuid, long createdAt) {
        public boolean isExpired() {
            return System.currentTimeMillis() - createdAt > 30_000L; // 30 detik masa pengawalan
        }
    }

    public record ReclaimResult(List<BedrockLink> revokedLinks, int deletedDbLinks, int deletedTokens) {}

    private final PlatformAdapter plugin;
    private final BedrockSyncRepository repository;
    private final AuthRepository authRepository;
    private final FloodgateService floodgateService;
    private final SecureRandom random = new SecureRandom();

    private final Map<String, BedrockLink> linksByXuid = new ConcurrentHashMap<>();
    private final Map<UUID, BedrockLink> linksByJavaUuid = new ConcurrentHashMap<>();
    private final Map<UUID, PendingSjbSession> pendingSessions = new ConcurrentHashMap<>();
    private final Map<UUID, PendingSjbSession> pendingByBedrockUuid = new ConcurrentHashMap<>();
    private final Map<String, PendingSjbSession> pendingByBedrockUsername = new ConcurrentHashMap<>();
    private final Map<String, PendingSjbSession> pendingByJavaUsername = new ConcurrentHashMap<>();
    private final Set<UUID> activeLinkedBedrockPlayers = ConcurrentHashMap.newKeySet();
    private final Set<String> activeLinkedBedrockUsernames = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Long> recentlyReclaimedUuids = new ConcurrentHashMap<>();
    private static final long RECLAIM_GRACE_MILLIS = 10_000L;

    private int handshakeHandlerId = -1;
    private final CancellableTask cleanupTask;
    private volatile ActivityLogService activityLogService;

    public void setActivityLogService(ActivityLogService activityLogService) {
        this.activityLogService = activityLogService;
    }

    public ActivityLogService getActivityLogService() {
        return activityLogService;
    }

    public BedrockSyncService(PlatformAdapter plugin, BedrockSyncRepository repository, AuthRepository authRepository, FloodgateService floodgateService) {
        this.plugin = plugin;
        this.repository = repository;
        this.authRepository = authRepository;
        this.floodgateService = floodgateService;

        loadCache();
        registerFloodgateHook();

        this.cleanupTask = plugin.runAsyncTimer(() -> {
            repository.cleanExpiredTokens();
            long reclaimCutoff = System.currentTimeMillis() - RECLAIM_GRACE_MILLIS;
            recentlyReclaimedUuids.entrySet().removeIf(entry -> entry.getValue() < reclaimCutoff);
            pendingSessions.entrySet().removeIf(entry -> {
                boolean expired = entry.getValue().isExpired();
                if (expired) {
                    PendingSjbSession s = entry.getValue();
                    pendingByJavaUsername.remove(s.javaUsername().toLowerCase());
                    if (s.bedrockUsername() != null) {
                        String cleanBedrock = s.bedrockUsername().startsWith(".") ? s.bedrockUsername().substring(1) : s.bedrockUsername();
                        pendingByBedrockUsername.remove(cleanBedrock.toLowerCase());
                    }
                    if (s.bedrockUuid() != null) pendingByBedrockUuid.remove(s.bedrockUuid());
                }
                return expired;
            });
        }, 60L, 60L);
    }

    public void loadCache() {
        repository.getAllLinks().thenAccept(links -> {
            Map<String, BedrockLink> newByXuid = new HashMap<>();
            Map<UUID, BedrockLink> newByJavaUuid = new HashMap<>();
            for (BedrockLink link : links) {
                newByXuid.put(link.bedrockXuid(), link);
                newByJavaUuid.put(link.javaUuid(), link);
            }
            linksByXuid.keySet().retainAll(newByXuid.keySet());
            linksByXuid.putAll(newByXuid);
            linksByJavaUuid.keySet().retainAll(newByJavaUuid.keySet());
            linksByJavaUuid.putAll(newByJavaUuid);
            plugin.getLogger().info("[SJB] Loaded " + links.size() + " Bedrock-Java links into in-memory cache.");
        });
    }

    private void registerFloodgateHook() {
        if (!floodgateService.isFloodgateInstalled()) {
            plugin.getLogger().info("[SJB] Floodgate not installed. Handshake hook skipped.");
            return;
        }

        try {
            HandshakeHandlers handlers = InstanceHolder.getHandshakeHandlers();
            if (handlers != null) {
                this.handshakeHandlerId = handlers.addHandshakeHandler(new BedrockHandshakeHandler(plugin, this, authRepository));
                plugin.getLogger().info("[SJB] BedrockHandshakeHandler successfully hooked into Floodgate engine (ID: " + handshakeHandlerId + ").");
            } else {
                plugin.getLogger().warning("[SJB] Floodgate InstanceHolder returned null HandshakeHandlers!");
            }
        } catch (Throwable t) {
            plugin.getLogger().log(Level.SEVERE, "[SJB] Failed to hook into Floodgate HandshakeHandlers!", t);
        }
    }

    public void unregisterFloodgateHook() {
        CancellableTask.cancelQuietly(cleanupTask);
        if (handshakeHandlerId != -1) {
            try {
                HandshakeHandlers handlers = InstanceHolder.getHandshakeHandlers();
                if (handlers != null) {
                    handlers.removeHandshakeHandler(handshakeHandlerId);
                }
            } catch (Throwable ignored) {}
        }
    }

    public Optional<BedrockLink> getCachedLinkByXuid(String xuid) {
        if (xuid == null) return Optional.empty();
        return Optional.ofNullable(linksByXuid.get(xuid));
    }

    public Optional<BedrockLink> getCachedLinkByJavaUuid(UUID javaUuid) {
        if (javaUuid == null) return Optional.empty();
        return Optional.ofNullable(linksByJavaUuid.get(javaUuid));
    }

    public void registerPendingHandshake(UUID javaUuid, String xuid, String javaUsername, String bedrockUsername, UUID bedrockUuid) {
        PendingSjbSession session = new PendingSjbSession(javaUuid, xuid, javaUsername, bedrockUsername, bedrockUuid, System.currentTimeMillis());
        pendingSessions.put(javaUuid, session);
        if (bedrockUuid != null) {
            pendingByBedrockUuid.put(bedrockUuid, session);
        }
        if (bedrockUsername != null) {
            String cleanBedrock = bedrockUsername.startsWith(".") ? bedrockUsername.substring(1) : bedrockUsername;
            pendingByBedrockUsername.put(cleanBedrock.toLowerCase(), session);
        }
        pendingByJavaUsername.put(javaUsername.toLowerCase(), session);
    }

    public boolean hasPendingSession(UUID javaUuid) {
        if (javaUuid == null) return false;
        PendingSjbSession session = pendingSessions.get(javaUuid);
        return session != null && !session.isExpired();
    }

    /**
     * Strictly detects an incoming Bedrock handshake by Bedrock UUID or Bedrock username.
     * NEVER matches Java username to avoid false-positives for incoming Java clients.
     */
    public Optional<PendingSjbSession> getPendingBedrockLogin(UUID clientUuid, String username) {
        if (clientUuid != null) {
            PendingSjbSession session = pendingByBedrockUuid.get(clientUuid);
            if (session != null && !session.isExpired()) return Optional.of(session);
        }
        if (username != null) {
            String clean = username.startsWith(".") ? username.substring(1) : username;
            PendingSjbSession session = pendingByBedrockUsername.get(clean.toLowerCase());
            if (session != null && !session.isExpired()) return Optional.of(session);
        }
        return Optional.empty();
    }

    public boolean isPendingBedrockLogin(UUID clientUuid, String username) {
        return getPendingBedrockLogin(clientUuid, username).isPresent();
    }

    /**
     * Checks if a Bedrock player is currently in-transit connecting to this Java username.
     */
    public boolean isBedrockLoginInProgress(String javaUsername) {
        if (javaUsername == null || javaUsername.trim().isEmpty()) {
            return false;
        }
        String clean = javaUsername.startsWith(".") ? javaUsername.substring(1) : javaUsername;
        PendingSjbSession session = pendingByJavaUsername.get(clean.toLowerCase());
        return session != null && !session.isExpired();
    }

    public boolean hasPendingSessionByUsername(String username) {
        return isBedrockLoginInProgress(username);
    }

    public boolean validatePendingHandshake(UUID javaUuid, String javaUsername) {
        PendingSjbSession session = pendingSessions.get(javaUuid);
        if (session == null || session.isExpired()) {
            return false;
        }
        return session.javaUuid().equals(javaUuid) && session.javaUsername().equalsIgnoreCase(javaUsername);
    }

    public void markActiveLinkedBedrock(UUID javaUuid, String javaUsername) {
        activeLinkedBedrockPlayers.add(javaUuid);
        if (javaUsername != null) {
            activeLinkedBedrockUsernames.add(javaUsername.toLowerCase());
        }
        PendingSjbSession session = pendingSessions.remove(javaUuid);
        if (session != null) {
            pendingByJavaUsername.remove(session.javaUsername().toLowerCase());
            if (session.bedrockUsername() != null) {
                String clean = session.bedrockUsername().startsWith(".") ? session.bedrockUsername().substring(1) : session.bedrockUsername();
                pendingByBedrockUsername.remove(clean.toLowerCase());
            }
            if (session.bedrockUuid() != null) pendingByBedrockUuid.remove(session.bedrockUuid());
        }
    }

    public void markActiveLinkedBedrock(UUID javaUuid) {
        Optional<BedrockLink> opt = getCachedLinkByJavaUuid(javaUuid);
        markActiveLinkedBedrock(javaUuid, opt.map(BedrockLink::javaUsername).orElse(null));
    }

    public boolean isActiveLinkedBedrock(UUID javaUuid) {
        return activeLinkedBedrockPlayers.contains(javaUuid);
    }

    public boolean isActiveLinkedBedrockByUsername(String javaUsername) {
        if (javaUsername == null) return false;
        String clean = javaUsername.startsWith(".") ? javaUsername.substring(1) : javaUsername;
        return activeLinkedBedrockUsernames.contains(clean.toLowerCase());
    }

    public void removeActiveLinkedBedrock(UUID javaUuid, String javaUsername) {
        activeLinkedBedrockPlayers.remove(javaUuid);
        if (javaUsername != null) {
            activeLinkedBedrockUsernames.remove(javaUsername.toLowerCase());
        }
    }

    public void removeActiveLinkedBedrock(UUID javaUuid) {
        activeLinkedBedrockPlayers.remove(javaUuid);
        Optional<BedrockLink> opt = getCachedLinkByJavaUuid(javaUuid);
        opt.ifPresent(bedrockLink -> activeLinkedBedrockUsernames.remove(bedrockLink.javaUsername().toLowerCase()));
    }

    public void cancelPendingHandshake(UUID javaUuid) {
        PendingSjbSession session = pendingSessions.remove(javaUuid);
        if (session != null) {
            pendingByJavaUsername.remove(session.javaUsername().toLowerCase());
            if (session.bedrockUsername() != null) {
                String clean = session.bedrockUsername().startsWith(".") ? session.bedrockUsername().substring(1) : session.bedrockUsername();
                pendingByBedrockUsername.remove(clean.toLowerCase());
            }
            if (session.bedrockUuid() != null) pendingByBedrockUuid.remove(session.bedrockUuid());
        }
    }

    // ==========================================
    // ACCOUNT LINKING WORKFLOW (MEMBER & ADMIN)
    // ==========================================

    public static String buildOfficialClaimKickMiniMessage(String javaUsername) {
        String safeName = (javaUsername != null && !javaUsername.isBlank()) ? javaUsername : "this account";
        return "<gold><b>MappleAuth Security</b></gold><newline><newline>" +
                "<red>Your Bedrock link to <b>" + safeName + "</b> was automatically removed.</red><newline>" +
                "<gray>The Official Minecraft owner has claimed this username.</gray><newline>" +
                "<white>Please reconnect to join with your Bedrock profile or link another Java account.</white>";
    }

    public static boolean isOfficialClaimConflict(BedrockLink link, AuthPlayer existingByUsername) {
        if (link == null || existingByUsername == null) {
            return false;
        }
        return (existingByUsername.isOfficial() || existingByUsername.isOfficialLocked())
                && !existingByUsername.getUuid().equals(link.javaUuid());
    }

    public static boolean matchesTokenTargetUuid(SyncToken syncToken, UUID targetUuid) {
        if (syncToken == null || targetUuid == null) {
            return false;
        }
        return syncToken.targetJavaUuid() == null || syncToken.targetJavaUuid().equals(targetUuid);
    }

    public boolean isOfficialOnly() {
        String mode = plugin.getConfig().getString("settings.bedrock.sjb-mode", "OFFICIAL");
        return "OFFICIAL".equalsIgnoreCase(mode);
    }

    public void initiateBedrockSync(PlatformPlayer bedrockPlayer, String targetJavaUsername) {
        if (!floodgateService.isBedrockPlayer(bedrockPlayer.getUniqueId())) {
            ChatUI.sendError(bedrockPlayer, "This command can only be initiated from Bedrock Edition!");
            return;
        }

        String xuid = floodgateService.getBedrockXuid(bedrockPlayer.getUniqueId());
        if (xuid == null || xuid.isEmpty()) {
            ChatUI.sendError(bedrockPlayer, "Failed to read your Xbox Live XUID from Floodgate!");
            return;
        }

        if (linksByXuid.containsKey(xuid)) {
            BedrockLink link = linksByXuid.get(xuid);
            ChatUI.sendError(bedrockPlayer, "Your Bedrock account is already linked to Java account <yellow>" + link.javaUsername() + "</yellow>! Use <white>/sync unlink</white> first.");
            return;
        }

        authRepository.findByUsername(targetJavaUsername).thenAccept(optTarget -> {
            if (optTarget.isEmpty()) {
                ChatUI.sendError(bedrockPlayer, "Java account <yellow>" + targetJavaUsername + "</yellow> is not registered on this server!");
                return;
            }

            AuthPlayer target = optTarget.get();
            if (isOfficialOnly() && !target.isOfficial() && !target.isOfficialLocked()) {
                ChatUI.sendError(bedrockPlayer, "Java account <yellow>" + targetJavaUsername + "</yellow> is not a verified Official Microsoft account! SJB linking is configured for Official accounts only.");
                return;
            }

            UUID targetUuid = target.getUuid();
            if (linksByJavaUuid.containsKey(targetUuid)) {
                ChatUI.sendError(bedrockPlayer, "Java account <yellow>" + targetJavaUsername + "</yellow> is already linked to another Bedrock account!");
                return;
            }

            // Generate 6-digit token (e.g. 482910)
            String token = String.format("%06d", random.nextInt(1_000_000));
            Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + (10 * 60 * 1000L));
            String cleanBedrockName = bedrockPlayer.getName().replace(".", "");

            repository.saveToken(token, xuid, cleanBedrockName, target.getUsername(), target.getUuid(), expiresAt).thenRun(() -> {
                ChatUI.sendHeader(bedrockPlayer, "MAPPLEAUTH", "LINKING INITIATED");
                ChatUI.sendItem(bedrockPlayer, "Target Java", "<yellow>" + target.getUsername() + "</yellow>");
                ChatUI.sendItem(bedrockPlayer, "Link Code", "<gold><b>" + token + "</b></gold>");
                ChatUI.sendItem(bedrockPlayer, "Expires In", "<white>10 minutes</white>");
                ChatUI.sendItem(bedrockPlayer, "Instruction", "<gray>Login to Java Edition as <yellow>" + target.getUsername() + "</yellow> and type: <gold>/sync " + token + "</gold></gray>");
                ChatUI.sendFooter(bedrockPlayer);
            });
        });
    }

    public void confirmJavaSync(PlatformPlayer javaPlayer, String token) {
        if (isOfficialOnly()) {
            authRepository.findByUuid(javaPlayer.getUniqueId()).thenAccept(optPlayer -> {
                boolean isOfficial = optPlayer.isPresent() && (optPlayer.get().isOfficial() || optPlayer.get().isOfficialLocked());
                if (!isOfficial) {
                    ChatUI.sendError(javaPlayer, "Only Official Microsoft Java accounts can be linked to Bedrock! SJB linking is configured for Official accounts only.");
                    return;
                }
                processConfirmJavaSync(javaPlayer, token);
            });
        } else {
            processConfirmJavaSync(javaPlayer, token);
        }
    }

    private void processConfirmJavaSync(PlatformPlayer javaPlayer, String token) {
        repository.findToken(token).thenAccept(optToken -> {
            if (optToken.isEmpty()) {
                ChatUI.sendError(javaPlayer, "Invalid or expired link code: <yellow>" + token + "</yellow>");
                return;
            }

            SyncToken syncToken = optToken.get();
            if (syncToken.isExpired()) {
                repository.deleteToken(token);
                ChatUI.sendError(javaPlayer, "Link code <yellow>" + token + "</yellow> has expired!");
                return;
            }

            if (!syncToken.targetJavaName().equalsIgnoreCase(javaPlayer.getName())) {
                ChatUI.sendError(javaPlayer, "This link code was generated for Java player <yellow>" + syncToken.targetJavaName() + "</yellow>, not you!");
                return;
            }

            UUID javaUuid = javaPlayer.getUniqueId();
            if (!matchesTokenTargetUuid(syncToken, javaUuid)) {
                repository.deleteToken(token);
                ChatUI.sendError(javaPlayer, "This link code is no longer valid because the target Java account identity changed.");
                return;
            }
            String javaName = javaPlayer.getName();
            String bedrockXuid = syncToken.bedrockXuid();
            String bedrockName = syncToken.bedrockName();

            repository.linkAccounts(javaUuid, javaName, bedrockXuid, bedrockName).thenRun(() -> {
                BedrockLink newLink = new BedrockLink(bedrockXuid, bedrockName, javaUuid, javaName, new Timestamp(System.currentTimeMillis()));
                linksByXuid.put(bedrockXuid, newLink);
                linksByJavaUuid.put(javaUuid, newLink);
                repository.deleteToken(token);
                if (activityLogService != null) {
                    activityLogService.log(
                            ActivityEventType.SJB_LINK,
                            javaUuid,
                            javaName,
                            null,
                            null,
                            javaPlayer.getIp(),
                            "Bedrock: " + bedrockName
                    );
                }

                ChatUI.sendHeader(javaPlayer, "MAPPLEAUTH", "ACCOUNT LINKED SUCCESSFULLY");
                ChatUI.sendItem(javaPlayer, "Bedrock Gamertag", "<green><b>" + bedrockName + "</b></green>");
                ChatUI.sendItem(javaPlayer, "Xbox Live XUID", "<gray>" + bedrockXuid + "</gray>");
                ChatUI.sendItem(javaPlayer, "Linked Java Profile", "<yellow>" + javaName + "</yellow>");
                ChatUI.sendFooter(javaPlayer);

                for (PlatformPlayer online : plugin.getOnlinePlayers()) {
                    if (online.getName().equalsIgnoreCase(bedrockName) || online.getName().equalsIgnoreCase("." + bedrockName)) {
                        online.kickMiniMessage(
                                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<green>Your Bedrock account has been linked to Java account <b>" + javaName + "</b>!</green><newline>" +
                                "<gray>Please reconnect from Bedrock Edition to join with your Java profile.</gray>"
                        );
                        break;
                    }
                }
            });
        });
    }

    public void initiateJavaSync(PlatformPlayer javaPlayer, String targetBedrockGamertag) {
        if (linksByJavaUuid.containsKey(javaPlayer.getUniqueId())) {
            BedrockLink link = linksByJavaUuid.get(javaPlayer.getUniqueId());
            ChatUI.sendError(javaPlayer, "Your Java account is already linked to Bedrock account <yellow>" + link.bedrockName() + "</yellow>! Use <white>/sync unlink</white> first.");
            return;
        }

        if (isOfficialOnly()) {
            authRepository.findByUuid(javaPlayer.getUniqueId()).thenAccept(optPlayer -> {
                boolean isOfficial = optPlayer.isPresent() && (optPlayer.get().isOfficial() || optPlayer.get().isOfficialLocked());
                if (!isOfficial) {
                    ChatUI.sendError(javaPlayer, "Only Official Microsoft Java accounts can be linked to Bedrock! SJB linking is configured for Official accounts only.");
                    return;
                }
                processInitiateJavaSync(javaPlayer, targetBedrockGamertag);
            });
        } else {
            processInitiateJavaSync(javaPlayer, targetBedrockGamertag);
        }
    }

    private void processInitiateJavaSync(PlatformPlayer javaPlayer, String targetBedrockGamertag) {
        String token = String.format("%06d", random.nextInt(1_000_000));
        Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + (10 * 60 * 1000L));
        String cleanTarget = targetBedrockGamertag != null ? targetBedrockGamertag.replace(".", "").trim() : "";

        repository.saveToken(token, "PENDING", cleanTarget, javaPlayer.getName(), javaPlayer.getUniqueId(), expiresAt).thenRun(() -> {
            ChatUI.sendHeader(javaPlayer, "MAPPLEAUTH", "LINKING INITIATED");
            ChatUI.sendItem(javaPlayer, "Java Profile", "<yellow>" + javaPlayer.getName() + "</yellow>");
            ChatUI.sendItem(javaPlayer, "Link Code", "<gold><b>" + token + "</b></gold>");
            ChatUI.sendItem(javaPlayer, "Expires In", "<white>10 minutes</white>");
            ChatUI.sendItem(javaPlayer, "Instruction", "<gray>Login to Bedrock Edition and type: <gold>/sync " + token + "</gold></gray>");
            ChatUI.sendFooter(javaPlayer);
        });
    }

    public void confirmBedrockSync(PlatformPlayer bedrockPlayer, String token) {
        if (!floodgateService.isBedrockPlayer(bedrockPlayer.getUniqueId())) {
            ChatUI.sendError(bedrockPlayer, "This command can only be executed from Bedrock Edition!");
            return;
        }

        String xuid = floodgateService.getBedrockXuid(bedrockPlayer.getUniqueId());
        if (xuid == null || xuid.isEmpty()) {
            ChatUI.sendError(bedrockPlayer, "Failed to read your Xbox Live XUID from Floodgate!");
            return;
        }

        if (linksByXuid.containsKey(xuid)) {
            BedrockLink link = linksByXuid.get(xuid);
            ChatUI.sendError(bedrockPlayer, "Your Bedrock account is already linked to Java account <yellow>" + link.javaUsername() + "</yellow>! Use <white>/sync unlink</white> first.");
            return;
        }

        repository.findToken(token).thenAccept(optToken -> {
            if (optToken.isEmpty()) {
                ChatUI.sendError(bedrockPlayer, "Invalid or expired link code: <yellow>" + token + "</yellow>");
                return;
            }

            SyncToken syncToken = optToken.get();
            if (syncToken.isExpired()) {
                repository.deleteToken(token);
                ChatUI.sendError(bedrockPlayer, "Link code <yellow>" + token + "</yellow> has expired!");
                return;
            }

            String cleanBedrockName = bedrockPlayer.getName().replace(".", "");
            if (syncToken.bedrockName() != null && !syncToken.bedrockName().isEmpty() && !syncToken.bedrockName().equalsIgnoreCase("PENDING")) {
                if (!syncToken.bedrockName().equalsIgnoreCase(cleanBedrockName)) {
                    ChatUI.sendError(bedrockPlayer, "This link code was generated for Bedrock player <yellow>" + syncToken.bedrockName() + "</yellow>, not you!");
                    return;
                }
            }

            String targetJavaName = syncToken.targetJavaName();
            authRepository.findByUsername(targetJavaName).thenAccept(optTarget -> {
                if (optTarget.isEmpty()) {
                    ChatUI.sendError(bedrockPlayer, "Target Java account <yellow>" + targetJavaName + "</yellow> was not found!");
                    return;
                }

                AuthPlayer target = optTarget.get();
                if (!matchesTokenTargetUuid(syncToken, target.getUuid())) {
                    repository.deleteToken(token);
                    ChatUI.sendError(bedrockPlayer, "This link code is no longer valid because the target Java account identity changed.");
                    return;
                }
                if (isOfficialOnly() && !target.isOfficial() && !target.isOfficialLocked()) {
                    ChatUI.sendError(bedrockPlayer, "Target Java account <yellow>" + targetJavaName + "</yellow> is not an Official Microsoft account! SJB linking is restricted to Official accounts only.");
                    return;
                }

                UUID javaUuid = target.getUuid();
                repository.linkAccounts(javaUuid, target.getUsername(), xuid, cleanBedrockName).thenRun(() -> {
                    BedrockLink newLink = new BedrockLink(xuid, cleanBedrockName, javaUuid, target.getUsername(), new Timestamp(System.currentTimeMillis()));
                    linksByXuid.put(xuid, newLink);
                    linksByJavaUuid.put(javaUuid, newLink);
                    repository.deleteToken(token);
                    if (activityLogService != null) {
                        activityLogService.log(
                                ActivityEventType.SJB_LINK,
                                javaUuid,
                                target.getUsername(),
                                null,
                                null,
                                bedrockPlayer.getIp(),
                                "Bedrock: " + cleanBedrockName
                        );
                    }

                    ChatUI.sendHeader(bedrockPlayer, "MAPPLEAUTH", "ACCOUNT LINKED SUCCESSFULLY");
                    ChatUI.sendItem(bedrockPlayer, "Bedrock Gamertag", "<green><b>" + cleanBedrockName + "</b></green>");
                    ChatUI.sendItem(bedrockPlayer, "Xbox Live XUID", "<gray>" + xuid + "</gray>");
                    ChatUI.sendItem(bedrockPlayer, "Linked Java Profile", "<yellow>" + target.getUsername() + "</yellow>");
                    ChatUI.sendFooter(bedrockPlayer);

                    bedrockPlayer.kickMiniMessage(
                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                            "<green>Your Bedrock account has been linked to Java account <b>" + target.getUsername() + "</b>!</green><newline>" +
                            "<gray>Please reconnect from Bedrock Edition to join with your Java profile.</gray>"
                    );
                });
            });
        });
    }

    public void unlinkJavaAccount(PlatformPlayer player) {
        UUID uuid = player.getUniqueId();
        Optional<BedrockLink> optLink = getCachedLinkByJavaUuid(uuid);
        if (optLink.isEmpty()) {
            ChatUI.sendError(player, "Your account does not have an active Bedrock link!");
            return;
        }

        BedrockLink link = optLink.get();
        repository.unlinkAccount(uuid).thenAccept(success -> {
            if (success) {
                linksByXuid.remove(link.bedrockXuid());
                linksByJavaUuid.remove(uuid);
                activeLinkedBedrockPlayers.remove(uuid);
                if (activityLogService != null) {
                    activityLogService.log(
                            ActivityEventType.SJB_UNLINK,
                            uuid,
                            link.javaUsername(),
                            null,
                            null,
                            player.getIp(),
                            "Bedrock: " + link.bedrockName()
                    );
                }

                ChatUI.sendSuccess(player, "Your Bedrock account link (<yellow>" + link.bedrockName() + "</yellow>) has been successfully removed!");
            } else {
                ChatUI.sendError(player, "Failed to unlink account. Please contact an administrator.");
            }
        });
    }

    public CompletableFuture<Void> forceLink(UUID javaUuid, String javaName, String bedrockXuid, String bedrockName) {
        return repository.linkAccounts(javaUuid, javaName, bedrockXuid, bedrockName).thenRun(() -> {
            BedrockLink link = new BedrockLink(bedrockXuid, bedrockName, javaUuid, javaName, new Timestamp(System.currentTimeMillis()));
            linksByXuid.put(bedrockXuid, link);
            linksByJavaUuid.put(javaUuid, link);
        });
    }

    public CompletableFuture<Boolean> forceUnlink(UUID javaUuid) {
        return repository.unlinkAccount(javaUuid).thenApply(success -> {
            if (success) {
                BedrockLink removed = linksByJavaUuid.get(javaUuid);
                if (removed != null) {
                    revokeLinkInMemory(removed);
                } else {
                    cancelPendingHandshake(javaUuid);
                    removeActiveLinkedBedrock(javaUuid);
                }
            }
            return success;
        });
    }

    public CompletableFuture<ReclaimResult> reclaimOfficialUsername(UUID officialUuid, String officialUsername) {
        if (officialUuid == null || officialUsername == null || officialUsername.isBlank()) {
            return CompletableFuture.completedFuture(new ReclaimResult(List.of(), 0, 0));
        }

        List<BedrockLink> revoked = new ArrayList<>();
        for (BedrockLink link : linksByJavaUuid.values()) {
            if (link.javaUsername() != null
                    && link.javaUsername().equalsIgnoreCase(officialUsername)
                    && !link.javaUuid().equals(officialUuid)) {
                revoked.add(link);
            }
        }
        for (BedrockLink link : revoked) {
            revokeLinkInMemory(link);
        }

        CompletableFuture<Integer> linksFuture = repository.deleteConflictingLinksByJavaName(officialUsername, officialUuid);
        CompletableFuture<Integer> tokensFuture = repository.deleteConflictingTokensByJavaName(officialUsername, officialUuid);
        return linksFuture.thenCombine(tokensFuture,
                (deletedLinks, deletedTokens) -> new ReclaimResult(List.copyOf(revoked), deletedLinks, deletedTokens));
    }

    public CompletableFuture<Boolean> revokeConflictingLink(BedrockLink link) {
        if (link == null) {
            return CompletableFuture.completedFuture(false);
        }
        revokeLinkInMemory(link);
        return repository.unlinkAccount(link.javaUuid())
                .thenCombine(repository.unlinkByXuid(link.bedrockXuid()), (byUuid, byXuid) -> byUuid || byXuid);
    }

    public boolean wasRecentlyReclaimed(UUID javaUuid) {
        if (javaUuid == null) {
            return false;
        }
        Long ts = recentlyReclaimedUuids.get(javaUuid);
        if (ts == null) {
            return false;
        }
        if ((System.currentTimeMillis() - ts) > RECLAIM_GRACE_MILLIS) {
            recentlyReclaimedUuids.remove(javaUuid, ts);
            return false;
        }
        return true;
    }

    private void revokeLinkInMemory(BedrockLink link) {
        linksByJavaUuid.remove(link.javaUuid());
        linksByXuid.remove(link.bedrockXuid());
        cancelPendingHandshake(link.javaUuid());
        removeActiveLinkedBedrock(link.javaUuid(), link.javaUsername());
        recentlyReclaimedUuids.put(link.javaUuid(), System.currentTimeMillis());
    }

    public void showSyncInfo(PlatformPlayer player) {
        UUID uuid = player.getUniqueId();
        Optional<BedrockLink> optLink = getCachedLinkByJavaUuid(uuid);

        ChatUI.sendHeader(player, "MAPPLEAUTH", "SYNCHRONIZATION JAVA-BEDROCK");
        if (optLink.isPresent()) {
            BedrockLink link = optLink.get();
            ChatUI.sendItem(player, "Status", "<green>Linked</green>");
            ChatUI.sendItem(player, "Bedrock Gamertag", "<yellow>" + link.bedrockName() + "</yellow>");
            ChatUI.sendItem(player, "Bedrock XUID", "<gray>" + link.bedrockXuid() + "</gray>");
            ChatUI.sendItem(player, "Linked Since", "<white>" + link.linkedAt() + "</white>");
            ChatUI.sendItem(player, "Action", "<gray>Type <yellow><b>/sync unlink</b></yellow> to disconnect.</gray>");
        } else {
            ChatUI.sendItem(player, "Status", "<gray>Not Linked</gray>");
            ChatUI.sendItem(player, "From Bedrock", "<gray>Type <yellow><b>/sync <javaUsername></b></yellow> to get a 6-digit link code.</gray>");
            ChatUI.sendItem(player, "From Java", "<gray>Type <yellow><b>/sync <6-digit-code></b></yellow> to confirm the link.</gray>");
        }
        ChatUI.sendFooter(player);
    }
}

package net.mapple.auth.service;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.database.BedrockSyncRepository;
import net.mapple.auth.database.BedrockSyncRepository.BedrockLink;
import net.mapple.auth.database.BedrockSyncRepository.SyncToken;
import net.mapple.auth.floodgate.BedrockHandshakeHandler;
import net.mapple.auth.floodgate.FloodgateService;
import net.mapple.auth.util.ChatUI;
import org.bukkit.entity.Player;
import org.geysermc.floodgate.api.InstanceHolder;
import org.geysermc.floodgate.api.handshake.HandshakeHandlers;

import java.security.SecureRandom;
import java.sql.Timestamp;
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

    private final MappleAuth plugin;
    private final BedrockSyncRepository repository;
    private final FloodgateService floodgateService;
    private final SecureRandom random = new SecureRandom();

    private final Map<String, BedrockLink> linksByXuid = new ConcurrentHashMap<>();
    private final Map<UUID, BedrockLink> linksByJavaUuid = new ConcurrentHashMap<>();
    private final Map<UUID, PendingSjbSession> pendingSessions = new ConcurrentHashMap<>();
    private final Map<UUID, PendingSjbSession> pendingByBedrockUuid = new ConcurrentHashMap<>();
    private final Map<String, PendingSjbSession> pendingSessionsByUsername = new ConcurrentHashMap<>();
    private final Set<UUID> activeLinkedBedrockPlayers = ConcurrentHashMap.newKeySet();

    private int handshakeHandlerId = -1;

    public BedrockSyncService(MappleAuth plugin, BedrockSyncRepository repository, FloodgateService floodgateService) {
        this.plugin = plugin;
        this.repository = repository;
        this.floodgateService = floodgateService;

        // 1. Muat seluruh cache tautan dari database ke memori
        loadCache();

        // 2. Hubungkan HandshakeHandler ke engine Floodgate resmi
        registerFloodgateHook();

        // 3. Task berkala membersihkan token & sesi pengawalan kadaluarsa
        plugin.getServer().getScheduler().runTaskTimerAsynchronously(plugin, () -> {
            repository.cleanExpiredTokens();
            pendingSessions.entrySet().removeIf(entry -> {
                boolean expired = entry.getValue().isExpired();
                if (expired) {
                    PendingSjbSession s = entry.getValue();
                    pendingSessionsByUsername.remove(s.javaUsername().toLowerCase());
                    pendingSessionsByUsername.remove(s.bedrockUsername().toLowerCase());
                    if (s.bedrockUuid() != null) pendingByBedrockUuid.remove(s.bedrockUuid());
                }
                return expired;
            });
        }, 1200L, 1200L); // Setiap 60 detik
    }

    public void loadCache() {
        repository.getAllLinks().thenAccept(links -> {
            linksByXuid.clear();
            linksByJavaUuid.clear();
            for (BedrockLink link : links) {
                linksByXuid.put(link.bedrockXuid(), link);
                linksByJavaUuid.put(link.javaUuid(), link);
            }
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
                this.handshakeHandlerId = handlers.addHandshakeHandler(new BedrockHandshakeHandler(plugin));
                plugin.getLogger().info("[SJB] BedrockHandshakeHandler successfully hooked into Floodgate engine (ID: " + handshakeHandlerId + ").");
            } else {
                plugin.getLogger().warning("[SJB] Floodgate InstanceHolder returned null HandshakeHandlers!");
            }
        } catch (Throwable t) {
            plugin.getLogger().log(Level.SEVERE, "[SJB] Failed to hook into Floodgate HandshakeHandlers!", t);
        }
    }

    public void unregisterFloodgateHook() {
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
        pendingSessionsByUsername.put(javaUsername.toLowerCase(), session);
        if (bedrockUsername != null) {
            pendingSessionsByUsername.put(bedrockUsername.toLowerCase(), session);
        }
    }

    public boolean hasPendingSession(UUID javaUuid) {
        if (javaUuid == null) return false;
        PendingSjbSession session = pendingSessions.get(javaUuid);
        return session != null && !session.isExpired();
    }

    public Optional<PendingSjbSession> getPendingJavaLogin(UUID clientUuid, String username) {
        if (clientUuid != null) {
            PendingSjbSession session = pendingSessions.get(clientUuid);
            if (session != null && !session.isExpired()) return Optional.of(session);
            session = pendingByBedrockUuid.get(clientUuid);
            if (session != null && !session.isExpired()) return Optional.of(session);
        }
        if (username != null) {
            String clean = username.startsWith(".") ? username.substring(1) : username;
            PendingSjbSession session = pendingSessionsByUsername.get(clean.toLowerCase());
            if (session != null && !session.isExpired()) return Optional.of(session);
        }
        return Optional.empty();
    }

    public boolean isPendingJavaLogin(UUID clientUuid, String username) {
        return getPendingJavaLogin(clientUuid, username).isPresent();
    }

    public boolean hasPendingSessionByUsername(String username) {
        if (username == null || username.trim().isEmpty()) {
            return false;
        }
        String clean = username.startsWith(".") ? username.substring(1) : username;
        PendingSjbSession session = pendingSessionsByUsername.get(clean.toLowerCase());
        return session != null && !session.isExpired();
    }

    public boolean validatePendingHandshake(UUID javaUuid, String javaUsername) {
        PendingSjbSession session = pendingSessions.get(javaUuid);
        if (session == null || session.isExpired()) {
            return false;
        }
        return session.javaUuid().equals(javaUuid) && session.javaUsername().equalsIgnoreCase(javaUsername);
    }

    public void markActiveLinkedBedrock(UUID javaUuid) {
        activeLinkedBedrockPlayers.add(javaUuid);
        PendingSjbSession session = pendingSessions.remove(javaUuid);
        if (session != null) {
            pendingSessionsByUsername.remove(session.javaUsername().toLowerCase());
            pendingSessionsByUsername.remove(session.bedrockUsername().toLowerCase());
            if (session.bedrockUuid() != null) pendingByBedrockUuid.remove(session.bedrockUuid());
        }
    }

    public boolean isActiveLinkedBedrock(UUID javaUuid) {
        return activeLinkedBedrockPlayers.contains(javaUuid);
    }

    public void removeActiveLinkedBedrock(UUID javaUuid) {
        activeLinkedBedrockPlayers.remove(javaUuid);
    }

    public void cancelPendingHandshake(UUID javaUuid) {
        PendingSjbSession session = pendingSessions.remove(javaUuid);
        if (session != null) {
            pendingSessionsByUsername.remove(session.javaUsername().toLowerCase());
            pendingSessionsByUsername.remove(session.bedrockUsername().toLowerCase());
            if (session.bedrockUuid() != null) pendingByBedrockUuid.remove(session.bedrockUuid());
        }
    }

    // ==========================================
    // ACCOUNT LINKING WORKFLOW (MEMBER & ADMIN)
    // ==========================================

    public void initiateBedrockSync(Player bedrockPlayer, String targetJavaUsername) {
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

        plugin.getAuthRepository().findByUsername(targetJavaUsername).thenAccept(optTarget -> {
            if (optTarget.isEmpty()) {
                ChatUI.sendError(bedrockPlayer, "Java account <yellow>" + targetJavaUsername + "</yellow> is not registered on this server!");
                return;
            }

            UUID targetUuid = optTarget.get().getUuid();
            if (linksByJavaUuid.containsKey(targetUuid)) {
                ChatUI.sendError(bedrockPlayer, "Java account <yellow>" + targetJavaUsername + "</yellow> is already linked to another Bedrock account!");
                return;
            }

            // Generate 6-digit token (e.g. 482910)
            String token = String.format("%06d", random.nextInt(1_000_000));
            Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + (10 * 60 * 1000L)); // 10 menit
            String cleanBedrockName = bedrockPlayer.getName().replace(".", "");

            repository.saveToken(token, xuid, cleanBedrockName, optTarget.get().getUsername(), expiresAt).thenRun(() -> {
                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    ChatUI.sendHeader(bedrockPlayer, "MAPPLEAUTH", "LINKING INITIATED");
                    ChatUI.sendItem(bedrockPlayer, "Target Java", "<yellow>" + optTarget.get().getUsername() + "</yellow>");
                    ChatUI.sendItem(bedrockPlayer, "Link Code", "<gold><b>" + token + "</b></gold>");
                    ChatUI.sendItem(bedrockPlayer, "Expires In", "<white>10 minutes</white>");
                    ChatUI.sendItem(bedrockPlayer, "Instruction", "<gray>Login to Java Edition as <yellow>" + optTarget.get().getUsername() + "</yellow> and type: <gold>/sync " + token + "</gold></gray>");
                    ChatUI.sendFooter(bedrockPlayer);
                });
            });
        });
    }

    public void confirmJavaSync(Player javaPlayer, String token) {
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
            String javaName = javaPlayer.getName();
            String bedrockXuid = syncToken.bedrockXuid();
            String bedrockName = syncToken.bedrockName();

            repository.linkAccounts(javaUuid, javaName, bedrockXuid, bedrockName).thenRun(() -> {
                // Update in-memory caches
                BedrockLink newLink = new BedrockLink(bedrockXuid, bedrockName, javaUuid, javaName, new Timestamp(System.currentTimeMillis()));
                linksByXuid.put(bedrockXuid, newLink);
                linksByJavaUuid.put(javaUuid, newLink);
                repository.deleteToken(token);

                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    ChatUI.sendHeader(javaPlayer, "MAPPLEAUTH", "ACCOUNT LINKED SUCCESSFULLY");
                    ChatUI.sendItem(javaPlayer, "Bedrock Gamertag", "<green><b>" + bedrockName + "</b></green>");
                    ChatUI.sendItem(javaPlayer, "Xbox Live XUID", "<gray>" + bedrockXuid + "</gray>");
                    ChatUI.sendItem(javaPlayer, "Linked Java Profile", "<yellow>" + javaName + "</yellow>");
                    ChatUI.sendFooter(javaPlayer);

                    // Kick Bedrock player if online so they reconnect with their linked Java identity
                    for (Player online : plugin.getServer().getOnlinePlayers()) {
                        if (online.getName().equalsIgnoreCase(bedrockName) || online.getName().equalsIgnoreCase("." + bedrockName)) {
                            online.kick(MiniMessage.miniMessage().deserialize(
                                    "<gradient:#f5af19:#e17055><b>MappleMC Security</b></gradient><newline><newline>" +
                                    "<green>Your Bedrock account has been linked to Java account <b>" + javaName + "</b>!</green><newline>" +
                                    "<gray>Please reconnect from Bedrock Edition to join with your Java profile.</gray>"
                            ));
                            break;
                        }
                    }
                });
            });
        });
    }

    public void unlinkJavaAccount(Player player) {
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

                plugin.getServer().getScheduler().runTask(plugin, () -> {
                    ChatUI.sendSuccess(player, "Your Bedrock account link (<yellow>" + link.bedrockName() + "</yellow>) has been successfully removed!");
                });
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
                BedrockLink removed = linksByJavaUuid.remove(javaUuid);
                if (removed != null) {
                    linksByXuid.remove(removed.bedrockXuid());
                }
                activeLinkedBedrockPlayers.remove(javaUuid);
            }
            return success;
        });
    }

    public void showSyncInfo(Player player) {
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

package net.mappleproject.mappleauth.bungee;

import net.mappleproject.mappleauth.common.proxy.ProxySessionManager;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.md_5.bungee.api.connection.PendingConnection;
import net.md_5.bungee.api.event.LoginEvent;
import net.md_5.bungee.api.event.PostLoginEvent;
import net.md_5.bungee.api.event.PreLoginEvent;
import net.md_5.bungee.api.plugin.Listener;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.event.EventHandler;
import net.md_5.bungee.event.EventPriority;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

public class BungeePreLoginListener implements Listener {

    private final Plugin plugin;
    private final BungeePlatformAdapter platform;
    private final ProxySessionManager sessionManager;
    private final FloodgateService floodgateService;

    public BungeePreLoginListener(
            Plugin plugin,
            BungeePlatformAdapter platform,
            ProxySessionManager sessionManager,
            FloodgateService floodgateService
    ) {
        this.plugin = plugin;
        this.platform = platform;
        this.sessionManager = sessionManager;
        this.floodgateService = floodgateService;
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onPreLogin(PreLoginEvent event) {
        if (event.isCancelled()) {
            return;
        }

        PendingConnection conn = event.getConnection();
        String username = conn.getName();
        UUID incomingUuid = conn.getUniqueId();
        String ip = extractIp(conn.getSocketAddress());

        boolean isFloodgateApi = incomingUuid != null && floodgateService.isBedrockPlayer(incomingUuid);
        String xuid = isFloodgateApi ? floodgateService.getBedrockXuid(incomingUuid) : null;
        String gamertag = isFloodgateApi ? floodgateService.getBedrockUsername(incomingUuid) : null;

        event.registerIntent(plugin);
        platform.runAsync(() -> {
            try {
                sessionManager.resolvePreLogin(username, incomingUuid, ip, isFloodgateApi, xuid, gamertag)
                        .whenComplete((decision, ex) -> {
                            try {
                                if (ex != null || decision == null) {
                                    event.setCancelled(true);
                                    event.setReason(BungeeMiniMessage.toSingleComponent(sessionManager.getThrottledMessage()));
                                    return;
                                }
                                switch (decision.action()) {
                                    case ALLOW_ONLINE_MODE -> conn.setOnlineMode(true);
                                    case ALLOW_OFFLINE_MODE -> conn.setOnlineMode(false);
                                    case DENY -> {
                                        event.setCancelled(true);
                                        event.setReason(BungeeMiniMessage.toSingleComponent(
                                                decision.denyReason() != null ? decision.denyReason() : sessionManager.getServiceUnavailableMessage()
                                        ));
                                    }
                                }
                            } finally {
                                event.completeIntent(plugin);
                            }
                        });
            } catch (Throwable t) {
                event.setCancelled(true);
                event.setReason(BungeeMiniMessage.toSingleComponent(sessionManager.getThrottledMessage()));
                event.completeIntent(plugin);
            }
        });
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onLogin(LoginEvent event) {
        if (event.isCancelled()) {
            return;
        }

        PendingConnection conn = event.getConnection();
        String username = conn.getName();
        UUID rawUuid = conn.getUniqueId();
        UUID effectiveUuid = rawUuid != null
                ? rawUuid
                : UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(StandardCharsets.UTF_8));
        String ip = extractIp(conn.getSocketAddress());

        boolean isFloodgatePlayer = floodgateService.isBedrockPlayer(effectiveUuid);
        boolean isFloodgateId = floodgateService.isFloodgateId(effectiveUuid);

        event.registerIntent(plugin);
        platform.runAsync(() -> {
            try {
                sessionManager.prepareSessionOnLogin(effectiveUuid, username, ip, conn.isOnlineMode(), isFloodgatePlayer, isFloodgateId)
                        .whenComplete((outcome, ex) -> {
                            try {
                                if (ex != null || outcome == null || !outcome.allowed()) {
                                    event.setCancelled(true);
                                    String reason = (outcome != null && outcome.denyReason() != null)
                                            ? outcome.denyReason()
                                            : sessionManager.getServiceUnavailableMessage();
                                    event.setReason(BungeeMiniMessage.toSingleComponent(reason));
                                }
                            } finally {
                                event.completeIntent(plugin);
                            }
                        });
            } catch (Throwable t) {
                event.setCancelled(true);
                event.setReason(BungeeMiniMessage.toSingleComponent(sessionManager.getServiceUnavailableMessage()));
                event.completeIntent(plugin);
            }
        });
    }

    @EventHandler(priority = EventPriority.NORMAL)
    public void onPostLogin(PostLoginEvent event) {
        sessionManager.activateSessionOnPostLogin(platform.wrapPlayer(event.getPlayer()));
    }

    private static String extractIp(SocketAddress addr) {
        if (addr instanceof InetSocketAddress inet && inet.getAddress() != null) {
            return inet.getAddress().getHostAddress();
        }
        return "127.0.0.1";
    }
}

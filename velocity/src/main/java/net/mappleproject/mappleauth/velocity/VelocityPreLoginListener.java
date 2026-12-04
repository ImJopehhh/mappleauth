package net.mappleproject.mappleauth.velocity;

import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.PostOrder;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.common.proxy.ProxySessionManager;
import net.mappleproject.mappleauth.floodgate.FloodgateService;

import java.net.InetSocketAddress;
import java.util.UUID;

public class VelocityPreLoginListener {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private final VelocityPlatformAdapter platform;
    private final ProxySessionManager sessionManager;
    private final FloodgateService floodgateService;

    public VelocityPreLoginListener(
            VelocityPlatformAdapter platform,
            ProxySessionManager sessionManager,
            FloodgateService floodgateService
    ) {
        this.platform = platform;
        this.sessionManager = sessionManager;
        this.floodgateService = floodgateService;
    }

    @Subscribe(order = PostOrder.LATE)
    public EventTask onPreLogin(PreLoginEvent event) {
        String username = event.getUsername();
        UUID incomingUuid = event.getUniqueId();
        InetSocketAddress addr = event.getConnection().getRemoteAddress();
        String ip = (addr != null && addr.getAddress() != null) ? addr.getAddress().getHostAddress() : "";

        boolean isFloodgateApi = incomingUuid != null && floodgateService.isBedrockPlayer(incomingUuid);
        String xuid = isFloodgateApi ? floodgateService.getBedrockXuid(incomingUuid) : null;
        String gamertag = isFloodgateApi ? floodgateService.getBedrockUsername(incomingUuid) : null;

        return EventTask.resumeWhenComplete(
                sessionManager.resolvePreLogin(username, incomingUuid, ip, isFloodgateApi, xuid, gamertag)
                        .thenAccept(decision -> {
                            switch (decision.action()) {
                                case ALLOW_ONLINE_MODE -> event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                                case ALLOW_OFFLINE_MODE -> event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                                case DENY -> event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                                        MM.deserialize(decision.denyReason() != null ? decision.denyReason() : sessionManager.getServiceUnavailableMessage())
                                ));
                            }
                        })
        );
    }

    @Subscribe(order = PostOrder.NORMAL)
    public EventTask onLogin(LoginEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        String username = player.getUsername();
        InetSocketAddress addr = player.getRemoteAddress();
        String ip = (addr != null && addr.getAddress() != null) ? addr.getAddress().getHostAddress() : "127.0.0.1";

        boolean isFloodgatePlayer = floodgateService.isBedrockPlayer(uuid);
        boolean isFloodgateId = floodgateService.isFloodgateId(uuid);

        return EventTask.resumeWhenComplete(
                sessionManager.prepareSessionOnLogin(uuid, username, ip, player.isOnlineMode(), isFloodgatePlayer, isFloodgateId)
                        .thenAccept(outcome -> {
                            if (!outcome.allowed()) {
                                event.setResult(ResultedEvent.ComponentResult.denied(
                                        MM.deserialize(outcome.denyReason() != null ? outcome.denyReason() : sessionManager.getServiceUnavailableMessage())
                                ));
                            }
                        })
        );
    }

    @Subscribe(order = PostOrder.NORMAL)
    public void onPostLogin(PostLoginEvent event) {
        sessionManager.activateSessionOnPostLogin(platform.wrapPlayer(event.getPlayer()));
    }
}

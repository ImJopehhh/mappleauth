package net.mappleproject.mappleauth.common.proxy;

import java.util.UUID;

/**
 * Platform callback implemented by Velocity and BungeeCord plugins to dispatch
 * signed bridge packets, transfer players between backend servers, and kick players.
 */
public interface ProxyBridgeMessenger {

    void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload);

    void connectPlayer(UUID playerUuid, String serverName);

    void disconnectPlayer(UUID playerUuid, String miniMessageReason);
}

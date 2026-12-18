package net.mappleproject.mappleauth.common.bridge;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class BridgeCodecConfigRpcTest {

    private static final String SECRET = "super-secret-proxy-auth-lobby-key-at-least-32-chars";

    private BridgeCodec newCodec(long nowMs) {
        return new BridgeCodec(new HmacSigner(SECRET), new NonceReplayCache(60_000L, 1000, () -> nowMs), 30_000L, () -> nowMs);
    }

    @Test
    void roundTripsConfigStateRequestAndResponseWithTamperAndReplayChecks() {
        long now = 1_700_000_000_000L;
        BridgeCodec sender = newCodec(now);
        BridgeCodec receiver = newCodec(now);

        UUID reqId = UUID.randomUUID();
        UUID playerId = UUID.randomUUID();
        BridgeConfigRpc.ConfigStateRequest req = new BridgeConfigRpc.ConfigStateRequest(reqId, playerId, "MYVICE", "127.0.0.1");
        byte[] reqFrame = sender.encodeConfigStateRequest(req);

        BridgeCodec.DecodedBridgeMessage decodedReq = receiver.decode(reqFrame);
        assertEquals(BridgeMessageType.CONFIG_STATE_REQUEST, decodedReq.type());
        assertEquals(playerId, decodedReq.targetUuid());
        assertEquals(req, decodedReq.configStateRequest());

        assertThrows(SecurityException.class, () -> receiver.decode(reqFrame), "Replay must be rejected");

        BridgeConfigRpc.ConfigStateResponse resp = new BridgeConfigRpc.ConfigStateResponse(
                reqId, playerId, false, true, false, "DIALOG", 120L, 60, 2, 0L, ""
        );
        byte[] respFrame = sender.encodeConfigStateResponse(resp);
        BridgeCodec.DecodedBridgeMessage decodedResp = receiver.decode(respFrame);
        assertEquals(BridgeMessageType.CONFIG_STATE_RESPONSE, decodedResp.type());
        assertEquals(resp, decodedResp.configStateResponse());

        byte[] tampered = respFrame.clone();
        tampered[tampered.length - 1] ^= 0x55;
        assertThrows(SecurityException.class, () -> receiver.decode(tampered));
    }

    @Test
    void roundTripsConfigAuthSubmitAndResult() {
        long now = 1_700_000_000_000L;
        BridgeCodec sender = newCodec(now);
        BridgeCodec receiver = newCodec(now);

        UUID reqId = UUID.randomUUID();
        UUID playerId = UUID.randomUUID();
        BridgeConfigRpc.ConfigAuthSubmit submit = new BridgeConfigRpc.ConfigAuthSubmit(
                reqId, playerId, "MYVICE", "10.0.0.2", "REGISTER", "secret123", "secret123", null, true
        );
        byte[] submitFrame = sender.encodeConfigAuthSubmit(submit);
        BridgeCodec.DecodedBridgeMessage decodedSubmit = receiver.decode(submitFrame);
        assertEquals(BridgeMessageType.CONFIG_AUTH_SUBMIT, decodedSubmit.type());
        assertEquals(submit, decodedSubmit.configAuthSubmit());

        BridgeConfigRpc.ConfigAuthResult result = new BridgeConfigRpc.ConfigAuthResult(
                reqId, playerId, BridgeConfigRpc.AuthStatus.LOCKED, "LOGIN", "Too many attempts", 30L
        );
        byte[] resultFrame = sender.encodeConfigAuthResult(result);
        BridgeCodec.DecodedBridgeMessage decodedResult = receiver.decode(resultFrame);
        assertEquals(BridgeMessageType.CONFIG_AUTH_RESULT, decodedResult.type());
        assertEquals(result, decodedResult.configAuthResult());
    }
}

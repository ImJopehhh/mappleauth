package net.mappleproject.mappleauth.common.bridge;

import net.mappleproject.mappleauth.model.AccountType;
import org.junit.jupiter.api.Test;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class HmacBridgeCodecTest {

    private static final String VALID_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void enforcesMinimumSharedSecretLength() {
        assertFalse(HmacSigner.isValidSecret(null));
        assertFalse(HmacSigner.isValidSecret(""));
        assertFalse(HmacSigner.isValidSecret("short-secret-123"));
        assertTrue(HmacSigner.isValidSecret(VALID_SECRET));
        assertThrows(IllegalArgumentException.class, () -> new HmacSigner("too-short"));
    }

    @Test
    void roundTripsSignedAuthStateAndRejectsTampering() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        HmacSigner signer = new HmacSigner(VALID_SECRET);
        NonceReplayCache replayCache = new NonceReplayCache(60_000L, 1_000, clock::get);
        BridgeCodec codec = new BridgeCodec(signer, replayCache, 30_000L, clock::get);

        BridgeAuthState state = new BridgeAuthState(
                UUID.randomUUID(),
                "Notch",
                AccountType.CRACK,
                false,
                true,
                true,
                false,
                null,
                null,
                "203.0.113.42"
        );

        byte[] packet = codec.encodeAuthState(state);

        // Tamper 1 bit in payload
        byte[] tampered = packet.clone();
        tampered[30] ^= 0x01;
        assertThrows(SecurityException.class, () -> codec.decode(tampered),
                "Tampered payload must be rejected by HMAC verification");

        // Original packet verifies and decodes once
        BridgeCodec.DecodedBridgeMessage decoded = codec.decode(packet);
        assertEquals(BridgeMessageType.AUTH_STATE, decoded.type());
        assertEquals(state, decoded.authState());

        // Replaying exact same packet must fail nonce check
        assertThrows(SecurityException.class, () -> codec.decode(packet),
                "Replayed packet nonce must be rejected");
    }

    @Test
    void rejectsExpiredTimestampOutsideClockSkewWindow() {
        AtomicLong clock = new AtomicLong(1_000_000L);
        HmacSigner signer = new HmacSigner(VALID_SECRET);
        NonceReplayCache replayCache = new NonceReplayCache(60_000L, 1_000, clock::get);
        BridgeCodec codec = new BridgeCodec(signer, replayCache, 30_000L, clock::get);

        UUID uuid = UUID.randomUUID();
        byte[] packet = codec.encodeSimple(BridgeMessageType.TOS_ACCEPTED, uuid);

        clock.addAndGet(31_000L);
        assertThrows(SecurityException.class, () -> codec.decode(packet),
                "Packet older than max clock skew must be rejected");
    }
}

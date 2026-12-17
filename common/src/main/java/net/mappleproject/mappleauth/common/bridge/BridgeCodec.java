package net.mappleproject.mappleauth.common.bridge;

import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.model.AccountType;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;
import java.util.function.LongSupplier;

/**
 * Encodes and cryptographically verifies {@code mappleauth:bridge} frames.
 */
public final class BridgeCodec {

    private static final int HEADER_WITHOUT_HMAC_BYTES = 1 + 1 + 8 + BridgeConstants.NONCE_LENGTH_BYTES;
    private static final int MIN_FRAME_BYTES = HEADER_WITHOUT_HMAC_BYTES + BridgeConstants.HMAC_LENGTH_BYTES;

    private final HmacSigner signer;
    private final NonceReplayCache replayCache;
    private final long maxClockSkewMillis;
    private final LongSupplier clock;
    private final SecureRandom random = new SecureRandom();

    public record DecodedBridgeMessage(BridgeMessageType type, UUID targetUuid, BridgeAuthState authState, String detail) {
    }

    public BridgeCodec(HmacSigner signer, NonceReplayCache replayCache) {
        this(signer, replayCache, BridgeConstants.DEFAULT_MAX_CLOCK_SKEW_MILLIS, System::currentTimeMillis);
    }

    public BridgeCodec(HmacSigner signer, NonceReplayCache replayCache, long maxClockSkewMillis, LongSupplier clock) {
        this.signer = Objects.requireNonNull(signer, "signer must not be null");
        this.replayCache = Objects.requireNonNull(replayCache, "replayCache must not be null");
        this.maxClockSkewMillis = Math.max(1_000L, maxClockSkewMillis);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    private static boolean isAuthLobbyEnabled(PluginConfig config) {
        return config.getBoolean("proxy.auth-lobby.enabled", config.getBoolean("proxy.bridge.enabled", true));
    }

    private static String resolveSharedSecret(PluginConfig config) {
        String s = config.getString("proxy.auth-lobby.shared-secret", "");
        if (s != null && !s.isBlank()) {
            return s;
        }
        return config.getString("proxy.bridge.shared-secret", "");
    }

    public static boolean isBridgeSecretInvalid(PluginConfig config, java.util.logging.Logger logger) {
        if (!isAuthLobbyEnabled(config)) {
            return false;
        }
        String secret = resolveSharedSecret(config);
        if (!HmacSigner.isValidSecret(secret)) {
            if (logger != null) {
                logger.severe("[Auth-Lobby] Invalid or short shared-secret (must be >= "
                        + BridgeConstants.MIN_SECRET_LENGTH + " chars).");
            }
            return true;
        }
        return false;
    }

    public static BridgeCodec fromConfig(PluginConfig config) {
        if (!isAuthLobbyEnabled(config)) {
            return null;
        }
        String secret = resolveSharedSecret(config);
        if (!HmacSigner.isValidSecret(secret)) {
            return null;
        }
        long maxSkewSeconds = Math.max(1L, config.getLong(
                "proxy.auth-lobby.max-clock-skew-seconds",
                config.getLong("proxy.bridge.max-clock-skew-seconds", 30L)
        ));
        HmacSigner signer = new HmacSigner(secret);
        NonceReplayCache replayCache = new NonceReplayCache(Math.max(30_000L, maxSkewSeconds * 2_000L), 20_000, System::currentTimeMillis);
        return new BridgeCodec(signer, replayCache, maxSkewSeconds * 1_000L, System::currentTimeMillis);
    }

    public byte[] encodeAuthState(BridgeAuthState state) {
        Objects.requireNonNull(state, "state must not be null");
        return signFrame(BridgeMessageType.AUTH_STATE, out -> {
            writeUuid(out, state.playerUuid());
            writeNullableUtf(out, state.username());
            out.writeUTF(state.accountType().name());
            out.writeBoolean(state.authenticated());
            out.writeBoolean(state.registered());
            out.writeBoolean(state.flaggedOfficial());
            out.writeBoolean(state.sjbLinked());
            writeNullableUtf(out, state.linkedJavaName());
            writeNullableUtf(out, state.bedrockGamertag());
            writeNullableUtf(out, state.realIp());
            out.writeBoolean(state.hideInventory());
        });
    }

    public byte[] encodeSimple(BridgeMessageType type, UUID targetUuid) {
        return encodeDetail(type, targetUuid, "");
    }

    public byte[] encodeDetail(BridgeMessageType type, UUID targetUuid, String detail) {
        if (type == BridgeMessageType.AUTH_STATE) {
            throw new IllegalArgumentException("Use encodeAuthState for AUTH_STATE");
        }
        return signFrame(type, out -> {
            writeUuid(out, targetUuid);
            writeNullableUtf(out, detail);
        });
    }

    public DecodedBridgeMessage decode(byte[] frame) {
        if (frame == null || frame.length < MIN_FRAME_BYTES || frame.length > BridgeConstants.MAX_FRAME_BYTES) {
            throw new SecurityException("Invalid bridge frame size");
        }

        int splitIdx = frame.length - BridgeConstants.HMAC_LENGTH_BYTES;
        byte[] signedBody = Arrays.copyOfRange(frame, 0, splitIdx);
        byte[] signature = Arrays.copyOfRange(frame, splitIdx, frame.length);

        // Authenticate before trusting timestamp, nonce, or payload parsing
        if (!signer.verify(signedBody, signature)) {
            throw new SecurityException("Invalid bridge HMAC signature");
        }

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(signedBody))) {
            byte version = in.readByte();
            if (version != BridgeConstants.PROTOCOL_VERSION) {
                throw new SecurityException("Unsupported bridge protocol version: " + version);
            }

            BridgeMessageType type = BridgeMessageType.fromCode(in.readByte());
            long timestamp = in.readLong();
            long skew = Math.abs(clock.getAsLong() - timestamp);
            if (skew > maxClockSkewMillis) {
                throw new SecurityException("Bridge packet expired (skew=" + skew + "ms)");
            }

            byte[] nonceBytes = new byte[BridgeConstants.NONCE_LENGTH_BYTES];
            in.readFully(nonceBytes);
            String nonceHex = HexFormat.of().formatHex(nonceBytes);
            if (!replayCache.markAndCheckFresh(nonceHex)) {
                throw new SecurityException("Replayed bridge packet detected");
            }

            if (type == BridgeMessageType.AUTH_STATE) {
                UUID uuid = readUuid(in);
                String username = readNullableUtf(in);
                AccountType accountType = AccountType.valueOf(in.readUTF());
                boolean authenticated = in.readBoolean();
                boolean registered = in.readBoolean();
                boolean flaggedOfficial = in.readBoolean();
                boolean sjbLinked = in.readBoolean();
                String linkedJava = readNullableUtf(in);
                String bedrockTag = readNullableUtf(in);
                String realIp = readNullableUtf(in);
                boolean hideInventory = in.available() > 0 && in.readBoolean();
                BridgeAuthState state = new BridgeAuthState(
                        uuid, username, accountType, authenticated, registered,
                        flaggedOfficial, sjbLinked, linkedJava, bedrockTag, realIp, hideInventory
                );
                return new DecodedBridgeMessage(type, uuid, state, null);
            } else {
                UUID uuid = readUuid(in);
                String detail = readNullableUtf(in);
                return new DecodedBridgeMessage(type, uuid, null, detail);
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("Malformed bridge payload", e);
        }
    }

    @FunctionalInterface
    private interface PayloadWriter {
        void write(DataOutputStream out) throws IOException;
    }

    private byte[] signFrame(BridgeMessageType type, PayloadWriter writer) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(baos);
            out.writeByte(BridgeConstants.PROTOCOL_VERSION);
            out.writeByte(type.code());
            out.writeLong(clock.getAsLong());
            byte[] nonce = new byte[BridgeConstants.NONCE_LENGTH_BYTES];
            random.nextBytes(nonce);
            out.write(nonce);
            writer.write(out);
            out.flush();

            byte[] body = baos.toByteArray();
            byte[] hmac = signer.sign(body);
            byte[] frame = new byte[body.length + hmac.length];
            System.arraycopy(body, 0, frame, 0, body.length);
            System.arraycopy(hmac, 0, frame, body.length, hmac.length);
            return frame;
        } catch (IOException e) {
            throw new IllegalStateException("Failed encoding bridge frame", e);
        }
    }

    private static void writeUuid(DataOutputStream out, UUID uuid) throws IOException {
        out.writeLong(uuid.getMostSignificantBits());
        out.writeLong(uuid.getLeastSignificantBits());
    }

    private static UUID readUuid(DataInputStream in) throws IOException {
        return new UUID(in.readLong(), in.readLong());
    }

    private static void writeNullableUtf(DataOutputStream out, String value) throws IOException {
        if (value == null) {
            out.writeBoolean(false);
        } else {
            out.writeBoolean(true);
            out.writeUTF(value);
        }
    }

    private static String readNullableUtf(DataInputStream in) throws IOException {
        return in.readBoolean() ? in.readUTF() : null;
    }
}

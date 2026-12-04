package net.mappleproject.mappleauth.common.bridge;

public final class BridgeConstants {

    public static final String CHANNEL = "mappleauth:bridge";
    public static final byte PROTOCOL_VERSION = 1;
    public static final int MIN_SECRET_LENGTH = 32;
    public static final int HMAC_LENGTH_BYTES = 32;
    public static final int NONCE_LENGTH_BYTES = 16;
    public static final int MAX_FRAME_BYTES = 16 * 1024;
    public static final long DEFAULT_MAX_CLOCK_SKEW_MILLIS = 30_000L;

    private BridgeConstants() {
    }
}

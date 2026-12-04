package net.mappleproject.mappleauth.common.bridge;

public enum BridgeMessageType {
    AUTH_STATE((byte) 1),
    AUTH_UNLOCK((byte) 2),
    TOS_ACCEPTED((byte) 3),
    HANDOFF_KICK((byte) 4);

    private final byte code;

    BridgeMessageType(byte code) {
        this.code = code;
    }

    public byte code() {
        return code;
    }

    public static BridgeMessageType fromCode(byte code) {
        for (BridgeMessageType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        throw new SecurityException("Unknown bridge message type: " + code);
    }
}

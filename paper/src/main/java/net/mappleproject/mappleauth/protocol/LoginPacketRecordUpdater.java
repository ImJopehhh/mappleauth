package net.mappleproject.mappleauth.protocol;

import java.lang.reflect.Constructor;
import java.lang.reflect.RecordComponent;

/**
 * Safely rebuilds immutable Java {@code record} login packets (such as Paper 1.21+/26.x
 * {@code ClientboundLoginPacket}) with {@code onlineMode = true} without using {@code Unsafe}.
 */
public final class LoginPacketRecordUpdater {

    private static final int FALLBACK_ONLINE_MODE_BOOLEAN_INDEX = 4;

    private LoginPacketRecordUpdater() {
    }

    /**
     * Reconstructs a {@code record} packet handle with {@code onlineMode} set to {@code true}.
     *
     * @return a new record instance if {@code onlineMode} changed from {@code false} to {@code true},
     * or {@code null} if the handle is not a record, has no matching component, or is already {@code true}.
     */
    public static Object enableOnlineModeOnRecord(Object packetHandle) throws ReflectiveOperationException {
        if (packetHandle == null || !packetHandle.getClass().isRecord()) {
            return null;
        }

        RecordComponent[] components = packetHandle.getClass().getRecordComponents();
        int targetIndex = findOnlineModeComponentIndex(components);
        if (targetIndex < 0) {
            return null;
        }

        Class<?>[] paramTypes = new Class<?>[components.length];
        Object[] args = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            paramTypes[i] = components[i].getType();
            args[i] = components[i].getAccessor().invoke(packetHandle);
        }

        if (Boolean.TRUE.equals(args[targetIndex])) {
            return null;
        }

        args[targetIndex] = Boolean.TRUE;
        Constructor<?> canonical = packetHandle.getClass().getDeclaredConstructor(paramTypes);
        canonical.setAccessible(true);
        return canonical.newInstance(args);
    }

    private static int findOnlineModeComponentIndex(RecordComponent[] components) {
        int booleanOrdinal = 0;
        int fallbackIndex = -1;

        for (int i = 0; i < components.length; i++) {
            if (components[i].getType() == boolean.class) {
                if ("onlineMode".equals(components[i].getName())) {
                    return i;
                }
                if (booleanOrdinal == FALLBACK_ONLINE_MODE_BOOLEAN_INDEX) {
                    fallbackIndex = i;
                }
                booleanOrdinal++;
            }
        }
        return fallbackIndex;
    }
}

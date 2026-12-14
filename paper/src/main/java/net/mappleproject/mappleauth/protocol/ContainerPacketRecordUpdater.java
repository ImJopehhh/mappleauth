package net.mappleproject.mappleauth.protocol;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.RecordComponent;
import java.util.Collections;
import java.util.List;

/**
 * Safely rebuilds immutable {@code ClientboundContainerSetContentPacket} records
 * with empty item slots for player inventory ({@code containerId == 0}) while in Limbo.
 */
public final class ContainerPacketRecordUpdater {

    private ContainerPacketRecordUpdater() {
    }

    /**
     * Reconstructs a {@code ClientboundContainerSetContentPacket} record with empty items
     * when {@code containerId == 0}, or returns {@code null} if not applicable.
     */
    public static Object clearPlayerContainerRecord(Object packetHandle) throws ReflectiveOperationException {
        if (packetHandle == null || !packetHandle.getClass().isRecord()) {
            return null;
        }

        RecordComponent[] components = packetHandle.getClass().getRecordComponents();
        if (components.length < 4) {
            return null;
        }

        Class<?>[] paramTypes = new Class<?>[components.length];
        Object[] args = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            paramTypes[i] = components[i].getType();
            args[i] = components[i].getAccessor().invoke(packetHandle);
        }

        if (!(args[0] instanceof Integer containerId) || containerId != 0) {
            return null;
        }

        Object emptyItem = resolveEmptyItem(components[3].getType(), args[3]);
        if (emptyItem == null) {
            return null;
        }

        int slotCount = (args[2] instanceof List<?> list) ? list.size() : 0;
        args[2] = Collections.nCopies(slotCount, emptyItem);
        args[3] = emptyItem;

        Constructor<?> canonical = packetHandle.getClass().getDeclaredConstructor(paramTypes);
        canonical.setAccessible(true);
        return canonical.newInstance(args);
    }

    private static Object resolveEmptyItem(Class<?> itemClass, Object sampleItem) {
        try {
            Field emptyField = itemClass.getField("EMPTY");
            return emptyField.get(null);
        } catch (ReflectiveOperationException ignored) {
        }
        if (sampleItem != null) {
            for (Field field : sampleItem.getClass().getFields()) {
                if (field.getType() == sampleItem.getClass() && java.lang.reflect.Modifier.isStatic(field.getModifiers())) {
                    try {
                        return field.get(null);
                    } catch (IllegalAccessException ignored) {
                    }
                }
            }
        }
        return null;
    }
}

package net.mapple.auth;

import org.junit.jupiter.api.Test;
import java.lang.reflect.Method;

class HHInterfaceTest {

    @Test
    void inspectHHInterface() {
        try {
            Class<?> c = Class.forName("org.geysermc.floodgate.api.handshake.HandshakeHandler");
            for (Method m : c.getMethods()) {
                System.out.println("HH_IF_METHOD: " + m.getName() + " -> " + m.getReturnType() + " (" + java.util.Arrays.toString(m.getParameterTypes()) + ")");
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}

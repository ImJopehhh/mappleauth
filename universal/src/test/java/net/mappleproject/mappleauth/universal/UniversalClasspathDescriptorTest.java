package net.mappleproject.mappleauth.universal;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UniversalClasspathDescriptorTest {

    @Test
    void allPlatformDescriptorsAndConfigTemplatesAreOnUniversalClasspath() {
        ClassLoader cl = UniversalClasspathDescriptorTest.class.getClassLoader();
        assertNotNull(cl.getResource("paper-plugin.yml"), "paper-plugin.yml missing");
        assertNotNull(cl.getResource("plugin.yml"), "plugin.yml missing");
        assertNotNull(cl.getResource("velocity-plugin.json"), "velocity-plugin.json missing");
        assertNotNull(cl.getResource("bungee.yml"), "bungee.yml missing");
        assertNotNull(cl.getResource("configs/config-standalone.yml"), "configs/config-standalone.yml missing");
        assertNotNull(cl.getResource("configs/config-proxy.yml"), "configs/config-proxy.yml missing");
        assertNotNull(cl.getResource("configs/config-paper-bridge.yml"), "configs/config-paper-bridge.yml missing");
    }
}

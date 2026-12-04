package net.mappleproject.mappleauth.bungee;

import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

import java.io.InputStream;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class BungeeDescriptorTest {

    @Test
    void bungeeYmlDeclaresExpectedMainVersionAndSoftDepend() throws Exception {
        try (InputStream in = BungeeDescriptorTest.class.getClassLoader().getResourceAsStream("bungee.yml")) {
            assertNotNull(in, "bungee.yml must be present on classpath");
            Map<String, Object> yaml = new Yaml().load(in);
            assertEquals("MappleAuth", yaml.get("name"));
            assertEquals("net.mappleproject.mappleauth.bungee.BungeeMappleAuth", yaml.get("main"));
            assertEquals("1.1.1", String.valueOf(yaml.get("version")));
            Object soft = yaml.get("softDepends");
            assertInstanceOf(List.class, soft);
            assertTrue(((List<?>) soft).contains("floodgate"));
        }
    }
}

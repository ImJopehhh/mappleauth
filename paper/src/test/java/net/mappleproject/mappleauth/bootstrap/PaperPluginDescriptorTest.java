package net.mappleproject.mappleauth.bootstrap;

import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class PaperPluginDescriptorTest {

    @Test
    void paperPluginDescriptorIsConfiguredCorrectlyWithoutGeyser() {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("paper-plugin.yml")) {
            assertNotNull(in, "paper-plugin.yml must exist");
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            assertEquals("MappleAuth", yaml.getString("name"));
            assertEquals("net.mappleproject.mappleauth.MappleAuth", yaml.getString("main"));
            assertEquals("net.mappleproject.mappleauth.bootstrap.MappleAuthBootstrap", yaml.getString("bootstrapper"));
            assertEquals("1.21.6", yaml.getString("api-version"));
            assertTrue(yaml.getBoolean("folia-supported"));
            assertFalse(yaml.getBoolean("dependencies.server.ProtocolLib.required"),
                    "ProtocolLib must be optional at descriptor level so bridge backends run without it");
            assertTrue(yaml.getBoolean("dependencies.server.ProtocolLib.join-classpath"));
            assertFalse(yaml.getBoolean("dependencies.server.floodgate.required"));
            assertTrue(yaml.getBoolean("dependencies.server.floodgate.join-classpath"));
            assertNull(yaml.get("dependencies.server.Geyser-Spigot"), "Geyser must not be in plugin dependencies");
            assertNull(yaml.get("commands"), "paper-plugin.yml must not declare legacy commands block");
            assertTrue(yaml.getBoolean("permissions.mappleauth\\.admin\\.*.children.mappleauth\\.admin\\.log", false)
                    || Boolean.TRUE.equals(yaml.getConfigurationSection("permissions.mappleauth.admin.*.children") != null
                    ? yaml.getConfigurationSection("permissions.mappleauth.admin.*.children").get("mappleauth.admin.log") : null),
                    "paper-plugin.yml must expose mappleauth.admin.log under mappleauth.admin.*");
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.log"),
                    "paper-plugin.yml must declare mappleauth.admin.log permission");
        } catch (Exception e) {
            fail("Failed reading paper-plugin.yml", e);
        }
    }

    @Test
    void legacyPluginYmlPointsToUnsupportedServerStub() {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("plugin.yml")) {
            assertNotNull(in, "Stub plugin.yml must exist for Spigot failsafe");
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            assertEquals("net.mappleproject.mappleauth.compat.UnsupportedServerStub", yaml.getString("main"));
        } catch (Exception e) {
            fail("Failed reading plugin.yml", e);
        }
    }
}

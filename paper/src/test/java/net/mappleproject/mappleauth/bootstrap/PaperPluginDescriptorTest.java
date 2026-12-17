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
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.player.resetpassword"),
                    "paper-plugin.yml must declare mappleauth.player.resetpassword");
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.password.set"),
                    "paper-plugin.yml must declare mappleauth.admin.password.set");
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.password.code"),
                    "paper-plugin.yml must declare mappleauth.admin.password.code");
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.log.view"),
                    "paper-plugin.yml must declare mappleauth.admin.log.view");
            assertNotNull(yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.updatenotify"),
                    "paper-plugin.yml must declare mappleauth.admin.updatenotify");
            var adminWildcard = yaml.getConfigurationSection("permissions").getConfigurationSection("mappleauth.admin.*");
            assertNotNull(adminWildcard, "paper-plugin.yml must declare mappleauth.admin.*");
            var children = adminWildcard.getConfigurationSection("children");
            assertNotNull(children);
            assertEquals(Boolean.TRUE, children.get("mappleauth.admin.reload"),
                    "mappleauth.admin.* must include mappleauth.admin.reload");
            assertEquals(Boolean.TRUE, children.get("mappleauth.admin.updatenotify"),
                    "mappleauth.admin.* must include mappleauth.admin.updatenotify");
            assertEquals(Boolean.TRUE, children.get("mappleauth.admin.password.*"),
                    "mappleauth.admin.* must include mappleauth.admin.password.*");
            assertEquals(Boolean.TRUE, children.get("mappleauth.admin.log.*"),
                    "mappleauth.admin.* must include mappleauth.admin.log.*");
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

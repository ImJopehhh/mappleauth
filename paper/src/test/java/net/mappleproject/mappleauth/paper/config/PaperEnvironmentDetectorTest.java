package net.mappleproject.mappleauth.paper.config;

import net.mappleproject.mappleauth.common.platform.ConfigTemplateInstaller;
import net.mappleproject.mappleauth.common.platform.YamlPluginConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class PaperEnvironmentDetectorTest {

    @Test
    void detectsStandaloneWhenNoProxyForwardingIsConfigured(@TempDir Path serverRoot) throws Exception {
        assertEquals(ConfigTemplateInstaller.EnvironmentProfile.STANDALONE,
                PaperEnvironmentDetector.detectProfile(serverRoot));

        Files.createDirectories(serverRoot.resolve("config"));
        Files.writeString(serverRoot.resolve("config/paper-global.yml"),
                "proxies:\n  velocity:\n    enabled: false\n  bungee-cord:\n    online-mode: true\n");
        Files.writeString(serverRoot.resolve("spigot.yml"),
                "settings:\n  bungeecord: false\n");

        assertEquals(ConfigTemplateInstaller.EnvironmentProfile.STANDALONE,
                PaperEnvironmentDetector.detectProfile(serverRoot));
    }

    @Test
    void detectsPaperBridgeWhenVelocityOrBungeeForwardingIsEnabled(@TempDir Path serverRoot) throws Exception {
        Files.createDirectories(serverRoot.resolve("config"));
        Files.writeString(serverRoot.resolve("config/paper-global.yml"),
                "proxies:\n  velocity:\n    enabled: true\n");

        assertEquals(ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                PaperEnvironmentDetector.detectProfile(serverRoot));

        Files.writeString(serverRoot.resolve("config/paper-global.yml"),
                "proxies:\n  velocity:\n    enabled: false\n");
        Files.writeString(serverRoot.resolve("spigot.yml"),
                "settings:\n  bungeecord: true\n");

        assertEquals(ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                PaperEnvironmentDetector.detectProfile(serverRoot));
    }

    @Test
    void proxyConfigGeneratesStrongRandomSecretWhilePaperBridgeIsMinimalAndBlank(@TempDir Path tempDir) throws Exception {
        Path proxyDir = tempDir.resolve("proxy");
        boolean generated = ConfigTemplateInstaller.installIfMissing(
                proxyDir, ConfigTemplateInstaller.EnvironmentProfile.PROXY, getClass().getClassLoader());
        assertTrue(generated);
        YamlPluginConfig proxyCfg = new YamlPluginConfig(proxyDir.resolve("config.yml"));
        assertTrue(proxyCfg.getBoolean("proxy.bridge.enabled", false));
        assertTrue(proxyCfg.getString("proxy.bridge.shared-secret", "").length() >= 32,
                "Proxy first-run config must auto-generate strong >= 32 char secret");
        assertEquals("SQLITE", proxyCfg.getString("database.type", ""));

        Path bridgeDir = tempDir.resolve("paper-bridge");
        ConfigTemplateInstaller.installIfMissing(
                bridgeDir, ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE, getClass().getClassLoader());
        YamlPluginConfig bridgeCfg = new YamlPluginConfig(bridgeDir.resolve("config.yml"));
        assertTrue(bridgeCfg.getBoolean("proxy.bridge.enabled", false));
        assertEquals("", bridgeCfg.getString("proxy.bridge.shared-secret", null),
                "Paper bridge config must start with blank shared-secret requiring admin paste");
        assertNull(bridgeCfg.getString("database.type", null),
                "Minimal Paper bridge config must omit unnecessary database section");
    }
}

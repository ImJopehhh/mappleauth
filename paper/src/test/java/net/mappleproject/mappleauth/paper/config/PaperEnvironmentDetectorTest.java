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
        assertTrue(proxyCfg.getBoolean("proxy.auth-lobby.enabled", false));
        assertTrue(proxyCfg.getString("proxy.auth-lobby.shared-secret", "").length() >= 32,
                "Proxy first-run config must auto-generate strong >= 32 char secret");
        assertEquals("SQLITE", proxyCfg.getString("database.type", ""));

        Path bridgeDir = tempDir.resolve("paper-bridge");
        ConfigTemplateInstaller.installIfMissing(
                bridgeDir, ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE, getClass().getClassLoader());
        YamlPluginConfig bridgeCfg = new YamlPluginConfig(bridgeDir.resolve("config.yml"));
        assertTrue(bridgeCfg.getBoolean("proxy.auth-lobby.enabled", false));
        assertEquals("", bridgeCfg.getString("proxy.auth-lobby.shared-secret", null),
                "Paper backend config must start with blank shared-secret requiring admin paste");
        assertTrue(bridgeCfg.getBoolean("proxy.proxy-guard.enabled", false));
        assertEquals("disconnect", bridgeCfg.getString("proxy.proxy-guard.mode", ""));
        assertNull(bridgeCfg.getString("database.type", null),
                "Minimal Paper backend config must omit unnecessary database section");
        assertEquals(250, bridgeCfg.getInt("settings.cracked.timeout-seconds", 0));
        assertEquals(250, proxyCfg.getInt("settings.cracked.timeout-seconds", 0));
    }

    @Test
    void detectsMissingVelocitySecretInPaperGlobal(@TempDir Path serverRoot) throws Exception {
        Files.createDirectories(serverRoot.resolve("config"));
        Files.writeString(serverRoot.resolve("config/paper-global.yml"),
                "proxies:\n  velocity:\n    enabled: true\n    secret: \"\"\n");

        var diagMissing = PaperEnvironmentDetector.inspectEnvironment(serverRoot);
        assertTrue(diagMissing.velocityEnabled());
        assertTrue(diagMissing.velocitySecretMissing());

        Files.writeString(serverRoot.resolve("config/paper-global.yml"),
                "proxies:\n  velocity:\n    enabled: true\n    secret: \"my-velocity-secret\"\n");

        var diagOk = PaperEnvironmentDetector.inspectEnvironment(serverRoot);
        assertTrue(diagOk.velocityEnabled());
        assertFalse(diagOk.velocitySecretMissing());
    }
}

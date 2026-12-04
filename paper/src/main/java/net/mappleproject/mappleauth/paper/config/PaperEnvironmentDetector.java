package net.mappleproject.mappleauth.paper.config;

import net.mappleproject.mappleauth.common.platform.ConfigTemplateInstaller.EnvironmentProfile;
import net.mappleproject.mappleauth.common.platform.YamlPluginConfig;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Detects whether a Paper/Folia/Purpur server is configured behind a Proxy
 * (Velocity modern forwarding or BungeeCord forwarding) so the appropriate default
 * config template is installed on first boot.
 */
public final class PaperEnvironmentDetector {

    private PaperEnvironmentDetector() {
    }

    public static EnvironmentProfile detectProfile(Path serverRoot) {
        return isProxyForwardingEnabled(serverRoot) ? EnvironmentProfile.PAPER_BRIDGE : EnvironmentProfile.STANDALONE;
    }

    public static boolean isProxyForwardingEnabled(Path serverRoot) {
        if (serverRoot == null) {
            return false;
        }
        Path paperGlobal = serverRoot.resolve("config").resolve("paper-global.yml");
        if (Files.isRegularFile(paperGlobal)) {
            YamlPluginConfig paperCfg = new YamlPluginConfig(paperGlobal);
            if (paperCfg.getBoolean("proxies.velocity.enabled", false)) {
                return true;
            }
        }

        Path spigotYml = serverRoot.resolve("spigot.yml");
        if (Files.isRegularFile(spigotYml)) {
            YamlPluginConfig spigotCfg = new YamlPluginConfig(spigotYml);
            if (spigotCfg.getBoolean("settings.bungeecord", false)) {
                return true;
            }
        }
        return false;
    }
}

package net.mappleproject.mappleauth.common.platform;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ConfigTemplateInstallerTest {

    @Test
    void installIfMissingDoesNotOverwriteExistingConfig(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        String original = "database:\n  type: SQLITE\n";
        Files.writeString(config, original, StandardCharsets.UTF_8);

        boolean generatedSecret = ConfigTemplateInstaller.installIfMissing(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                getClass().getClassLoader()
        );

        assertFalse(generatedSecret);
        assertEquals(original, Files.readString(config, StandardCharsets.UTF_8));
    }

    @Test
    void backupAndReplaceWithProfileBacksUpOldConfigAndInstallsPaperBridge(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        String legacyStandalone = "database:\n  type: SQLITE\nsettings:\n  debug: false\n";
        Files.writeString(config, legacyStandalone, StandardCharsets.UTF_8);

        Path backupPath = ConfigTemplateInstaller.backupAndReplaceWithProfile(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                "config-standalone-old.yml",
                getClass().getClassLoader()
        );

        assertEquals(tempDir.resolve("config-standalone-old.yml"), backupPath);
        assertTrue(Files.exists(backupPath));
        assertEquals(legacyStandalone, Files.readString(backupPath, StandardCharsets.UTF_8));

        String newConfig = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(newConfig.contains("proxy:"));
        assertTrue(newConfig.contains("auth-lobby:"));
        assertTrue(newConfig.contains("proxy-guard:"));
        assertTrue(newConfig.contains("enabled: true"));
        assertTrue(newConfig.contains("shared-secret: \"\""));
    }

    @Test
    void backupAndReplaceUsesUniqueNameWhenBackupAlreadyExists(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        Path existingBackup = tempDir.resolve("config-standalone-old.yml");
        Files.writeString(existingBackup, "first-backup", StandardCharsets.UTF_8);
        Files.writeString(config, "second-config", StandardCharsets.UTF_8);

        Path secondBackup = ConfigTemplateInstaller.backupAndReplaceWithProfile(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                "config-standalone-old.yml",
                getClass().getClassLoader()
        );

        assertNotEquals(existingBackup, secondBackup);
        assertEquals("first-backup", Files.readString(existingBackup, StandardCharsets.UTF_8));
        assertEquals("second-config", Files.readString(secondBackup, StandardCharsets.UTF_8));
    }

    @Test
    void standaloneTemplateIncludesTabHeadsModeOfficialOnly(@TempDir Path tempDir) throws Exception {
        ConfigTemplateInstaller.installIfMissing(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.STANDALONE,
                getClass().getClassLoader()
        );
        String config = Files.readString(tempDir.resolve("config.yml"), StandardCharsets.UTF_8);
        assertTrue(config.contains("tab-heads-mode: OFFICIAL_ONLY"), "Standalone config must default tab-heads-mode to OFFICIAL_ONLY");
        assertTrue(config.contains("max-rows: 150000"), "Standalone config must include activity-log max-rows: 150000 under database");
        YamlPluginConfig parsed = new YamlPluginConfig(tempDir.resolve("config.yml"));
        assertEquals(250, parsed.getInt("settings.cracked.timeout-seconds", 0));
    }

    @Test
    void syncMissingDefaultsUpdatesLegacyConfigWithoutOverwritingCustomValues(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        String legacyConfig = """
                # Custom user header comment
                database:
                  type: MYSQL
                  mysql:
                    host: "10.20.30.40"
                    port: 3306
                    database: "custom_db"
                    username: "custom_user"
                    password: "secret_value"
                    use-ssl: true
                  sqlite:
                    file: custom.db

                settings:
                  debug: true
                """;
        Files.writeString(config, legacyConfig, StandardCharsets.UTF_8);

        boolean updated = ConfigTemplateInstaller.syncMissingDefaults(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.STANDALONE,
                getClass().getClassLoader()
        );
        assertTrue(updated, "Legacy config missing database.activity-log must be updated");

        YamlPluginConfig parsed = new YamlPluginConfig(config);
        assertEquals("MYSQL", parsed.getString("database.type", ""));
        assertEquals("10.20.30.40", parsed.getString("database.mysql.host", ""));
        assertEquals("custom.db", parsed.getString("database.sqlite.file", ""));
        assertTrue(parsed.getBoolean("settings.debug", false));

        assertTrue(parsed.getBoolean("database.activity-log.enabled", false));
        assertEquals(30, parsed.getInt("database.activity-log.retention-days", 0));
        assertEquals(150000, parsed.getInt("database.activity-log.max-rows", 0));
        assertEquals(2, parsed.getInt("database.activity-log.batch-flush-seconds", 0));
        assertEquals(2000, parsed.getInt("database.activity-log.max-queue-size", 0));
        assertEquals("OFFICIAL_ONLY", parsed.getString("settings.tab-heads-mode", ""));

        String afterText = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(afterText.contains("# Custom user header comment"), "User comments must be preserved");
        assertFalse(ConfigTemplateInstaller.syncMissingDefaults(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.STANDALONE,
                getClass().getClassLoader()
        ), "Second sync must be a no-op");
    }

    @Test
    void syncMissingDefaultsPreservesLegacyBridgeKeyWithoutAddingDuplicateAuthLobby(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        String legacyBackend = """
                proxy:
                  bridge:
                    enabled: true
                    shared-secret: "0123456789abcdef0123456789abcdef"
                """;
        Files.writeString(config, legacyBackend, StandardCharsets.UTF_8);

        assertTrue(ConfigTemplateInstaller.syncMissingDefaults(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                getClass().getClassLoader()
        ));

        String synced = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(synced.contains("proxy-guard:"), "Missing proxy-guard section must be synced");
        assertFalse(synced.contains("auth-lobby:"), "Legacy proxy.bridge must not receive a duplicate auth-lobby block");
    }

    @Test
    void proxyTemplateUsesStandaloneStyleAuthUiModeWithoutAmbiguousPreJoinDialog(@TempDir Path tempDir) throws Exception {
        ConfigTemplateInstaller.installIfMissing(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PROXY,
                getClass().getClassLoader()
        );
        String text = Files.readString(tempDir.resolve("config.yml"), StandardCharsets.UTF_8);
        assertTrue(text.contains("auth-ui-mode: DIALOG"));
        assertTrue(text.contains("max-pending-config-global: 60"));
        assertTrue(text.contains("max-pending-config-per-ip: 2"));
        assertFalse(text.contains("pre-join-dialog:"), "Proxy config must not use ambiguous nested pre-join-dialog block");
    }
}

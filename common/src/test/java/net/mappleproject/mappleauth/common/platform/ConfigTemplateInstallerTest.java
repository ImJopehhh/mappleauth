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
                "config.standalone.bak.yml",
                getClass().getClassLoader()
        );

        assertEquals(tempDir.resolve("config.standalone.bak.yml"), backupPath);
        assertTrue(Files.exists(backupPath));
        assertEquals(legacyStandalone, Files.readString(backupPath, StandardCharsets.UTF_8));

        String newConfig = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(newConfig.contains("proxy:"));
        assertTrue(newConfig.contains("bridge:"));
        assertTrue(newConfig.contains("enabled: true"));
        assertTrue(newConfig.contains("shared-secret: \"\""));
    }

    @Test
    void backupAndReplaceUsesUniqueNameWhenBackupAlreadyExists(@TempDir Path tempDir) throws Exception {
        Path config = tempDir.resolve("config.yml");
        Path existingBackup = tempDir.resolve("config.standalone.bak.yml");
        Files.writeString(existingBackup, "first-backup", StandardCharsets.UTF_8);
        Files.writeString(config, "second-config", StandardCharsets.UTF_8);

        Path secondBackup = ConfigTemplateInstaller.backupAndReplaceWithProfile(
                tempDir,
                ConfigTemplateInstaller.EnvironmentProfile.PAPER_BRIDGE,
                "config.standalone.bak.yml",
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
    }
}

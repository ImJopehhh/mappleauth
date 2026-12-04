package net.mappleproject.mappleauth.database;

import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class SqliteDefaultTest {

    @Test
    void configDefaultsToSqlite() {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("configs/config-standalone.yml")) {
            assertNotNull(in, "configs/config-standalone.yml resource must exist");
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            assertEquals("SQLITE", yaml.getString("database.type"));
            assertEquals("database.db", yaml.getString("database.sqlite.file"));
        } catch (Exception e) {
            fail("Failed to read configs/config-standalone.yml", e);
        }
    }

    @Test
    void resolveSqliteFileCreatesPluginFolderAndReturnsFileInside(@TempDir Path tempDir) {
        File pluginFolder = tempDir.resolve("MappleAuth").toFile();
        assertFalse(pluginFolder.exists());

        File resolved = DatabaseManager.resolveSqliteFile(pluginFolder, "database.db");

        assertTrue(pluginFolder.exists(), "Plugin data folder must be created so sqlite file is visible");
        assertEquals(new File(pluginFolder, "database.db").getAbsolutePath(), resolved.getAbsolutePath());
    }
}

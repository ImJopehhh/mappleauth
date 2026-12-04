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
    void resolveSqliteFileCreatesDataSubfolderAndReturnsFileInside(@TempDir Path tempDir) {
        File pluginFolder = tempDir.resolve("MappleAuth").toFile();
        assertFalse(pluginFolder.exists());

        File resolved = DatabaseManager.resolveSqliteFile(pluginFolder, "database.db");

        File expectedDataDir = new File(pluginFolder, "data");
        assertTrue(expectedDataDir.exists(), "Plugin data subfolder must be created for SQLite files");
        assertEquals(new File(expectedDataDir, "database.db").getAbsolutePath(), resolved.getAbsolutePath());
    }

    @Test
    void resolveSqliteFileMigratesLegacyRootFilesIntoDataSubfolder(@TempDir Path tempDir) throws Exception {
        File pluginFolder = tempDir.resolve("MappleAuth").toFile();
        assertTrue(pluginFolder.mkdirs());

        File legacyDb = new File(pluginFolder, "database.db");
        File legacyWal = new File(pluginFolder, "database.db-wal");
        File legacyShm = new File(pluginFolder, "database.db-shm");
        java.nio.file.Files.writeString(legacyDb.toPath(), "db-content");
        java.nio.file.Files.writeString(legacyWal.toPath(), "wal-content");
        java.nio.file.Files.writeString(legacyShm.toPath(), "shm-content");

        File resolved = DatabaseManager.resolveSqliteFile(pluginFolder, "database.db");

        File expectedDataDir = new File(pluginFolder, "data");
        assertEquals(new File(expectedDataDir, "database.db").getAbsolutePath(), resolved.getAbsolutePath());
        assertFalse(legacyDb.exists());
        assertFalse(legacyWal.exists());
        assertFalse(legacyShm.exists());
        assertEquals("db-content", java.nio.file.Files.readString(resolved.toPath()));
        assertEquals("wal-content", java.nio.file.Files.readString(new File(expectedDataDir, "database.db-wal").toPath()));
        assertEquals("shm-content", java.nio.file.Files.readString(new File(expectedDataDir, "database.db-shm").toPath()));
    }
}

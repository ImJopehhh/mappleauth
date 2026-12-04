package net.mappleproject.mappleauth.database;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseDriverResolverTest {

    @Test
    void sha256HexRejectsTamperedDriverFile(@TempDir Path tempDir) throws Exception {
        Path corruptJar = tempDir.resolve("libs").resolve("sqlite-jdbc-3.46.1.0.jar");
        Files.createDirectories(corruptJar.getParent());
        Files.writeString(corruptJar, "not-a-valid-sqlite-jar");

        ClassLoader emptyLoader = new URLClassLoader(new URL[0], null);
        DatabaseDriverResolver.DriverDownloader failingDownloader = target -> {
            throw new IOException("network disabled in test");
        };

        IOException ex = assertThrows(IOException.class, () ->
                DatabaseDriverResolver.ensureSqliteDriver(tempDir, Logger.getLogger("Test"), emptyLoader, failingDownloader)
        );
        assertTrue(ex.getMessage().contains("network disabled") || ex.getMessage().contains("checksum"));
        // Tampered file should have been removed before attempting re-download
        assertFalse(Files.exists(corruptJar));
    }

    @Test
    void onClasspathReturnsOnClasspathWhenSqliteDriverPresent() throws Exception {
        DatabaseDriverResolver.DriverResolution resolution = DatabaseDriverResolver.ensureSqliteDriver(
                Path.of("."),
                Logger.getLogger("Test"),
                DatabaseDriverResolver.class.getClassLoader(),
                target -> {
                    throw new AssertionError("Should not download when SQLite is already on classpath");
                }
        );
        assertEquals(DatabaseDriverResolver.DriverResolution.ON_CLASSPATH, resolution);
    }
}

package net.mappleproject.mappleauth.universal;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

import static org.junit.jupiter.api.Assertions.*;

class UniversalJarPackageVerifyTest {

    @Test
    void shadedUniversalJarContainsAllPlatformsRelocationsAndNoForbiddenPlatformApis() throws Exception {
        Path jarPath = Files.exists(Path.of("..", "target", "MappleAuth-1.2.0.jar"))
                ? Path.of("..", "target", "MappleAuth-1.2.0.jar")
                : Path.of("target", "MappleAuth-1.2.0.jar");
        assertTrue(Files.isRegularFile(jarPath), "Expected shaded universal JAR at " + jarPath.toAbsolutePath());

        Set<String> names = new HashSet<>();
        boolean hasHikari = false;
        boolean hasBcrypt = false;
        boolean hasSnakeyaml = false;
        boolean hasBstats = false;

        try (JarFile jar = new JarFile(jarPath.toFile())) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                names.add(name);
                if (name.startsWith("net/mappleproject/mappleauth/libs/hikari/")) hasHikari = true;
                if (name.startsWith("net/mappleproject/mappleauth/libs/jbcrypt/")) hasBcrypt = true;
                if (name.startsWith("net/mappleproject/mappleauth/libs/snakeyaml/")) hasSnakeyaml = true;
                if (name.startsWith("net/mappleproject/mappleauth/libs/bstats/")) hasBstats = true;

                assertFalse(name.startsWith("org/bstats/"), "Forbidden un-relocated bStats class in Universal JAR: " + name);
                assertFalse(name.startsWith("org/apache/logging/log4j/"), "Forbidden Log4j class in Universal JAR: " + name);

                assertFalse(name.startsWith("net/kyori/"), "Forbidden un-relocated Adventure class in Universal JAR: " + name);
                assertFalse(name.startsWith("org/bukkit/"), "Forbidden Bukkit API in Universal JAR: " + name);
                assertFalse(name.startsWith("com/velocitypowered/"), "Forbidden Velocity API in Universal JAR: " + name);
                assertFalse(name.startsWith("net/md_5/"), "Forbidden Bungee API in Universal JAR: " + name);
                assertFalse(name.startsWith("org/sqlite/"), "Forbidden SQLite binary in Universal JAR: " + name);
            }

            assertTrue(names.contains("paper-plugin.yml"));
            assertTrue(names.contains("plugin.yml"));
            assertTrue(names.contains("velocity-plugin.json"));
            assertTrue(names.contains("bungee.yml"));
            assertTrue(names.contains("configs/config-standalone.yml"));
            assertTrue(names.contains("configs/config-proxy.yml"));
            assertTrue(names.contains("configs/config-paper-bridge.yml"));
            assertTrue(hasHikari, "Relocated HikariCP classes missing");
            assertTrue(hasBcrypt, "Relocated jBCrypt classes missing");
            assertTrue(hasSnakeyaml, "Relocated SnakeYAML classes missing");
            assertTrue(hasBstats, "Relocated bStats classes missing");

            String paperYml = new String(jar.getInputStream(jar.getEntry("paper-plugin.yml")).readAllBytes(), StandardCharsets.UTF_8);
            String bungeeYml = new String(jar.getInputStream(jar.getEntry("bungee.yml")).readAllBytes(), StandardCharsets.UTF_8);
            String velocityJson = new String(jar.getInputStream(jar.getEntry("velocity-plugin.json")).readAllBytes(), StandardCharsets.UTF_8);

            assertTrue(paperYml.contains("version: '1.2.0'") || paperYml.contains("version: 1.2.0"), paperYml);
            assertTrue(bungeeYml.contains("version: '1.2.0'") || bungeeYml.contains("version: 1.2.0"), bungeeYml);
            assertTrue(velocityJson.contains("\"version\":\"1.2.0\"") || velocityJson.contains("\"version\": \"1.2.0\""), velocityJson);
        }
    }
}

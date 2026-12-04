package net.mappleproject.mappleauth.database;

import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseConfigValidatorTest {

    @Test
    void mysqlDefaultsInConfigAreBlank() {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("configs/config-standalone.yml")) {
            assertNotNull(in);
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            assertEquals("", yaml.getString("database.mysql.host"));
            assertEquals("", yaml.getString("database.mysql.database"));
            assertEquals("", yaml.getString("database.mysql.username"));
            assertEquals("", yaml.getString("database.mysql.password"));
        } catch (Exception e) {
            fail("Failed reading configs/config-standalone.yml", e);
        }
    }

    @Test
    void emptyMysqlFieldsTriggerUnconfiguredValidationFailure() {
        var result = DatabaseConfigValidator.validateMySql("", 3306, "", "", "");
        assertFalse(result.valid());
        assertTrue(result.unconfigured());
    }

    @Test
    void localhostWithPopulatedCredentialsPassesValidation() {
        var result = DatabaseConfigValidator.validateMySql("localhost", 3306, "mappledata", "mappledata_user", "secret123");
        assertTrue(result.valid(), "Local MySQL setups using localhost must not trigger false-positive lockdown");
        assertFalse(result.unconfigured());
    }

    @Test
    void invalidPortFailsValidationWithoutMarkingUnconfigured() {
        var result = DatabaseConfigValidator.validateMySql("localhost", 0, "mappledata", "user", "pass");
        assertFalse(result.valid());
        assertFalse(result.unconfigured());
    }
}

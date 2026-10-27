package net.mappleproject.mappleauth.database;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DatabaseTypeTest {

    @Test
    void testFromString() {
        assertEquals(DatabaseType.SQLITE, DatabaseType.fromString("SQLITE"));
        assertEquals(DatabaseType.SQLITE, DatabaseType.fromString("sqlite"));
        assertEquals(DatabaseType.MYSQL, DatabaseType.fromString("MYSQL"));
        assertEquals(DatabaseType.MYSQL, DatabaseType.fromString("mysql"));
        assertEquals(DatabaseType.SQLITE, DatabaseType.fromString(null));
        assertEquals(DatabaseType.SQLITE, DatabaseType.fromString("UNKNOWN"));
    }
}

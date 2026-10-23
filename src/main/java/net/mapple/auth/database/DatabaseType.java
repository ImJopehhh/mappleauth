package net.mapple.auth.database;

public enum DatabaseType {
    SQLITE,
    MYSQL;

    public static DatabaseType fromString(String type) {
        if (type == null) {
            return SQLITE;
        }
        try {
            return valueOf(type.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return SQLITE;
        }
    }
}

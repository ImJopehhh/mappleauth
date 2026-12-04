package net.mappleproject.mappleauth.common.platform;

import java.util.List;

/**
 * Platform-independent YAML configuration contract shared across Paper, Velocity, and BungeeCord.
 */
public interface PluginConfig {

    String getString(String path, String defaultValue);

    int getInt(String path, int defaultValue);

    long getLong(String path, long defaultValue);

    boolean getBoolean(String path, boolean defaultValue);

    List<String> getStringList(String path);

    void reload();
}

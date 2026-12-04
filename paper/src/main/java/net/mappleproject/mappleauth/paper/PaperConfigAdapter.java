package net.mappleproject.mappleauth.paper;

import net.mappleproject.mappleauth.common.platform.PluginConfig;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.List;

public class PaperConfigAdapter implements PluginConfig {

    private final JavaPlugin plugin;

    public PaperConfigAdapter(JavaPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public String getString(String path, String defaultValue) {
        return plugin.getConfig().getString(path, defaultValue);
    }

    @Override
    public int getInt(String path, int defaultValue) {
        return plugin.getConfig().getInt(path, defaultValue);
    }

    @Override
    public long getLong(String path, long defaultValue) {
        return plugin.getConfig().getLong(path, defaultValue);
    }

    @Override
    public boolean getBoolean(String path, boolean defaultValue) {
        return plugin.getConfig().getBoolean(path, defaultValue);
    }

    @Override
    public List<String> getStringList(String path) {
        return plugin.getConfig().getStringList(path);
    }

    @Override
    public void reload() {
        plugin.reloadConfig();
    }
}

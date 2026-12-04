package net.mappleproject.mappleauth.compat;

import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Loaded only by legacy Bukkit/Spigot/CraftBukkit servers that ignore paper-plugin.yml.
 * Intentionally avoids Paper, Adventure, and ProtocolLib imports so it fails gracefully without linkage errors.
 */
public final class UnsupportedServerStub extends JavaPlugin {

    @Override
    public void onEnable() {
        String serverName = Bukkit.getName();
        String serverVersion = Bukkit.getVersion();
        getLogger().severe("================================================================");
        getLogger().severe("MappleAuth does not support " + serverName + " (" + serverVersion + ")!");
        getLogger().severe("MappleAuth is a native Paper Plugin requiring Paper, Purpur, or Folia 1.21.6+.");
        getLogger().severe("Please switch your server software to Paper, Purpur, or Folia. Disabling plugin...");
        getLogger().severe("================================================================");
        getServer().getPluginManager().disablePlugin(this);
    }
}

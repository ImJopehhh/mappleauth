package net.mappleproject.mappleauth.compat;

import org.bukkit.Bukkit;

public final class ServerCompatibilityChecker {

    private ServerCompatibilityChecker() {}

    public static boolean isJavaSupported() {
        return isJavaSupported(Runtime.version().feature());
    }

    public static boolean isJavaSupported(int featureVersion) {
        return featureVersion >= 21;
    }

    public static boolean isServerCompatible() {
        return isServerCompatible(
                hasClass("io.papermc.paper.dialog.Dialog"),
                hasClass("io.papermc.paper.threadedregions.scheduler.EntityScheduler")
        );
    }

    public static boolean isServerCompatible(boolean hasDialogApi, boolean hasPaperSchedulerApi) {
        return hasDialogApi && hasPaperSchedulerApi;
    }

    public static boolean isFoliaRuntime() {
        return hasClass("io.papermc.paper.threadedregions.RegionizedServer");
    }

    public static String detectPlatform() {
        return detectPlatform(isFoliaRuntime(), Bukkit.getName());
    }

    public static String detectPlatform(boolean hasFoliaClass, String serverName) {
        if (hasFoliaClass) {
            return "Folia";
        }
        if (serverName != null && !serverName.isBlank()) {
            return serverName;
        }
        return "Paper";
    }

    private static boolean hasClass(String fqcn) {
        try {
            Class.forName(fqcn, false, ServerCompatibilityChecker.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }
}

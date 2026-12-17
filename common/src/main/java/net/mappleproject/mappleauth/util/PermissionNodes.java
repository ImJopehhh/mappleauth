package net.mappleproject.mappleauth.util;

import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * Central hierarchical permission taxonomy ({@code command.subcommand.arg} with {@code .*} wildcard
 * inheritance at every level) separating {@code mappleauth.player.*} and {@code mappleauth.admin.*}.
 */
public final class PermissionNodes {

    public static final String PLAYER_WILDCARD = "mappleauth.player.*";
    public static final String PLAYER_LOGIN = "mappleauth.player.login";
    public static final String PLAYER_REGISTER = "mappleauth.player.register";
    public static final String PLAYER_LOGOUT = "mappleauth.player.logout";
    public static final String PLAYER_CHANGEPASSWORD = "mappleauth.player.changepassword";
    public static final String PLAYER_RESETPASSWORD = "mappleauth.player.resetpassword";
    public static final String PLAYER_PROFILE = "mappleauth.player.profile";
    public static final String PLAYER_SYNC_WILDCARD = "mappleauth.player.sync.*";
    public static final String PLAYER_SYNC_LINK = "mappleauth.player.sync.link";
    public static final String PLAYER_SYNC_UNLINK = "mappleauth.player.sync.unlink";

    public static final String ADMIN_WILDCARD = "mappleauth.admin.*";
    public static final String ADMIN_PASSWORD_WILDCARD = "mappleauth.admin.password.*";
    public static final String ADMIN_PASSWORD_SET = "mappleauth.admin.password.set";
    public static final String ADMIN_PASSWORD_CODE = "mappleauth.admin.password.code";
    public static final String ADMIN_LOG_WILDCARD = "mappleauth.admin.log.*";
    public static final String ADMIN_LOG_VIEW = "mappleauth.admin.log.view";
    public static final String ADMIN_INFO = "mappleauth.admin.info";
    public static final String ADMIN_ALTS_WILDCARD = "mappleauth.admin.alts.*";
    public static final String ADMIN_ALTS_SCAN = "mappleauth.admin.alts.scan";
    public static final String ADMIN_ALTS_NOTIFY = "mappleauth.admin.alts.notify";
    public static final String ADMIN_CHECKIP = "mappleauth.admin.checkip";
    public static final String ADMIN_EXEMPTALT_WILDCARD = "mappleauth.admin.exemptalt.*";
    public static final String ADMIN_EXEMPTALT_ADD = "mappleauth.admin.exemptalt.add";
    public static final String ADMIN_EXEMPTALT_REMOVE = "mappleauth.admin.exemptalt.remove";
    public static final String ADMIN_EXEMPTALT_LIST = "mappleauth.admin.exemptalt.list";
    public static final String ADMIN_UNREGISTER = "mappleauth.admin.unregister";
    public static final String ADMIN_LOCK = "mappleauth.admin.lock";
    public static final String ADMIN_UNLOCK = "mappleauth.admin.unlock";
    public static final String ADMIN_FORCELINK = "mappleauth.admin.forcelink";
    public static final String ADMIN_UNLINK = "mappleauth.admin.unlink";
    public static final String ADMIN_RELOAD = "mappleauth.admin.reload";
    public static final String ADMIN_UPDATE_NOTIFY = "mappleauth.admin.updatenotify";

    private static final List<String> ALL_ADMIN_COMMAND_NODES = List.of(
            ADMIN_PASSWORD_SET,
            ADMIN_PASSWORD_CODE,
            ADMIN_LOG_VIEW,
            ADMIN_INFO,
            ADMIN_ALTS_SCAN,
            ADMIN_CHECKIP,
            ADMIN_EXEMPTALT_ADD,
            ADMIN_EXEMPTALT_REMOVE,
            ADMIN_EXEMPTALT_LIST,
            ADMIN_UNREGISTER,
            ADMIN_LOCK,
            ADMIN_UNLOCK,
            ADMIN_FORCELINK,
            ADMIN_UNLINK,
            ADMIN_RELOAD
    );

    private PermissionNodes() {
    }

    /**
     * Checks {@code permission} plus every parent wildcard (e.g. {@code a.b.c -> a.b.*, a.*, *})
     * so LuckPerms, BungeeCord groups, Velocity, and Paper behave consistently.
     */
    public static boolean hasHierarchicalPermission(Predicate<String> directCheck, String permission) {
        if (directCheck == null || permission == null || permission.isBlank()) {
            return false;
        }
        String normalized = permission.trim().toLowerCase(Locale.ROOT);
        if (directCheck.test(normalized)) {
            return true;
        }
        int dot = normalized.lastIndexOf('.');
        while (dot > 0) {
            String wildcard = normalized.substring(0, dot) + ".*";
            if (directCheck.test(wildcard)) {
                return true;
            }
            dot = normalized.lastIndexOf('.', dot - 1);
        }
        return directCheck.test("*");
    }

    public static boolean hasAnyPermission(Predicate<String> directCheck, String... permissions) {
        if (permissions == null) {
            return false;
        }
        for (String perm : permissions) {
            if (hasHierarchicalPermission(directCheck, perm)) {
                return true;
            }
        }
        return false;
    }

    public static boolean canUseAnyAdminCommand(Predicate<String> directCheck) {
        if (hasHierarchicalPermission(directCheck, ADMIN_WILDCARD)) {
            return true;
        }
        for (String node : ALL_ADMIN_COMMAND_NODES) {
            if (hasHierarchicalPermission(directCheck, node)) {
                return true;
            }
        }
        return false;
    }
}

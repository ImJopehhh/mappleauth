package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PermissionNodesTest {

    @Test
    void matchesExactAndHierarchicalWildcardsAcrossAllLevels() {
        Set<String> perms = Set.of("mappleauth.admin.password.*");
        assertTrue(PermissionNodes.hasHierarchicalPermission(perms::contains, PermissionNodes.ADMIN_PASSWORD_SET));
        assertTrue(PermissionNodes.hasHierarchicalPermission(perms::contains, PermissionNodes.ADMIN_PASSWORD_CODE));
        assertFalse(PermissionNodes.hasHierarchicalPermission(perms::contains, PermissionNodes.ADMIN_UNREGISTER));

        Set<String> allAdmin = Set.of("mappleauth.admin.*");
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_PASSWORD_SET));
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_PASSWORD_CODE));
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_RELOAD));
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_LOG_VIEW));
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_EXEMPTALT_ADD));
        assertTrue(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.ADMIN_UPDATE_NOTIFY));
        assertFalse(PermissionNodes.hasHierarchicalPermission(allAdmin::contains, PermissionNodes.PLAYER_LOGIN));
    }

    @Test
    void separatesPlayerAndAdminScopesStrictly() {
        Set<String> playerOnly = Set.of("mappleauth.player.*");
        assertTrue(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.PLAYER_LOGIN));
        assertTrue(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.PLAYER_RESETPASSWORD));
        assertTrue(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.PLAYER_SYNC_LINK));
        assertTrue(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.PLAYER_SYNC_UNLINK));
        assertFalse(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.ADMIN_INFO));
        assertFalse(PermissionNodes.hasHierarchicalPermission(playerOnly::contains, PermissionNodes.ADMIN_RELOAD));
    }

    @Test
    void recognizesAnyAdminNodeForCommandVisibility() {
        assertTrue(PermissionNodes.canUseAnyAdminCommand(Set.of(PermissionNodes.ADMIN_PASSWORD_CODE)::contains));
        assertTrue(PermissionNodes.canUseAnyAdminCommand(Set.of(PermissionNodes.ADMIN_RELOAD)::contains));
        assertFalse(PermissionNodes.canUseAnyAdminCommand(Set.of(PermissionNodes.PLAYER_RESETPASSWORD)::contains));
    }
}

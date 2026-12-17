package net.mappleproject.mappleauth.limbo;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class LimboCommandWhitelistTest {

    @Test
    void allowsBaseAndNamespacedAuthCommands() {
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/login secret123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/l secret123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/register pass123 pass123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/reg pass123 pass123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/mauth login secret123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/mappleauth:login secret123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/mappleauth:register pass123 pass123"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/resetpassword ABC12345 newPass1 newPass1"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/resetpw ABC12345 newPass1 newPass1"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/mappleauth:resetpassword ABC12345 newPass1 newPass1"));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/help"));
    }

    @Test
    void blocksNonAuthCommandsInLimbo() {
        assertFalse(AuthLimboListener.isAllowedLimboCommand("/op attacker"));
        assertFalse(AuthLimboListener.isAllowedLimboCommand("/sync 123456"));
        assertFalse(AuthLimboListener.isAllowedLimboCommand("/tp 0 100 0"));
        assertFalse(AuthLimboListener.isAllowedLimboCommand("/bukkit:plugins"));
        assertFalse(AuthLimboListener.isAllowedLimboCommand(""));
    }

    @Test
    void allowsConfiguredExtraWhitelistCommandsOnlyWhenExplicitlyListed() {
        List<String> extra = List.of("/rules", "discord");
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/rules", extra));
        assertTrue(AuthLimboListener.isAllowedLimboCommand("/discord", extra));
        assertFalse(AuthLimboListener.isAllowedLimboCommand("/server survival", extra));
    }
}

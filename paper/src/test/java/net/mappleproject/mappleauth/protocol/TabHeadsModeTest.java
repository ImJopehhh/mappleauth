package net.mappleproject.mappleauth.protocol;

import net.mappleproject.mappleauth.model.AccountType;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class TabHeadsModeTest {

    @Test
    void parsesConfiguredModesAndDefaultsToOfficialOnly() {
        assertEquals(TabHeadsMode.OFFICIAL_ONLY, TabHeadsMode.fromConfig(null));
        assertEquals(TabHeadsMode.OFFICIAL_ONLY, TabHeadsMode.fromConfig(""));
        assertEquals(TabHeadsMode.OFFICIAL_ONLY, TabHeadsMode.fromConfig("unknown"));
        assertEquals(TabHeadsMode.OFFICIAL_ONLY, TabHeadsMode.fromConfig("official_only"));
        assertEquals(TabHeadsMode.OFFICIAL_ONLY, TabHeadsMode.fromConfig("OFFICIAL"));
        assertEquals(TabHeadsMode.ALL, TabHeadsMode.fromConfig("all"));
        assertEquals(TabHeadsMode.DISABLED, TabHeadsMode.fromConfig("disabled"));
        assertEquals(TabHeadsMode.DISABLED, TabHeadsMode.fromConfig("off"));
    }

    @Test
    void officialOnlyEnablesOnlineModeOnlyForVerifiedNonBedrockJavaPlayers() {
        UUID v4Uuid = UUID.fromString("e9467b23-b4d2-4d3f-8522-3b341bb7bb53");
        UUID offlineUuid = UUID.nameUUIDFromBytes("OfflinePlayer:Cracked".getBytes(StandardCharsets.UTF_8));

        assertTrue(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(AccountType.OFFICIAL, v4Uuid, false));
        assertFalse(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(AccountType.CRACK, offlineUuid, false));
        assertFalse(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(AccountType.BEDROCK, v4Uuid, true));
        assertFalse(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(AccountType.OFFICIAL, v4Uuid, true));

        // Fallback when session was already cleared
        assertTrue(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(null, v4Uuid, false));
        assertFalse(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(null, offlineUuid, false));
        assertFalse(TabHeadsMode.OFFICIAL_ONLY.shouldEnableOnlineMode(null, v4Uuid, true));
    }

    @Test
    void allAndDisabledModesBehaveAsExpected() {
        UUID offlineUuid = UUID.nameUUIDFromBytes("OfflinePlayer:Cracked".getBytes(StandardCharsets.UTF_8));
        UUID v4Uuid = UUID.fromString("e9467b23-b4d2-4d3f-8522-3b341bb7bb53");

        assertTrue(TabHeadsMode.ALL.shouldEnableOnlineMode(AccountType.CRACK, offlineUuid, false));
        assertTrue(TabHeadsMode.ALL.shouldEnableOnlineMode(AccountType.BEDROCK, v4Uuid, true));

        assertFalse(TabHeadsMode.DISABLED.shouldEnableOnlineMode(AccountType.OFFICIAL, v4Uuid, false));
        assertFalse(TabHeadsMode.DISABLED.shouldEnableOnlineMode(AccountType.CRACK, offlineUuid, false));
    }
}

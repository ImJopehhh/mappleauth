package net.mappleproject.mappleauth.protocol;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class LoginPacketRecordUpdaterTest {

    public record SampleLoginPacket(
            int playerId,
            boolean hardcore,
            Set<String> levels,
            int maxPlayers,
            int chunkRadius,
            int simulationDistance,
            boolean reducedDebugInfo,
            boolean showDeathScreen,
            boolean doLimitedCrafting,
            String commonSpawnInfo,
            boolean onlineMode,
            boolean enforcesSecureChat
    ) {
    }

    public record ObfuscatedLikeLoginPacket(
            int a,
            boolean b0,
            boolean b1,
            boolean b2,
            boolean b3,
            boolean b4,
            boolean b5
    ) {
    }

    @Test
    void reconstructsLoginRecordWithOnlineModeTruePreservingAllOtherFields() throws Exception {
        SampleLoginPacket original = new SampleLoginPacket(
                1732, false, Set.of("minecraft:overworld"), 20, 10, 10,
                false, true, false, "spawn", false, true
        );

        Object updatedObj = LoginPacketRecordUpdater.enableOnlineModeOnRecord(original);
        assertInstanceOf(SampleLoginPacket.class, updatedObj);
        SampleLoginPacket updated = (SampleLoginPacket) updatedObj;

        assertTrue(updated.onlineMode());
        assertEquals(1732, updated.playerId());
        assertFalse(updated.hardcore());
        assertEquals(Set.of("minecraft:overworld"), updated.levels());
        assertEquals(20, updated.maxPlayers());
        assertFalse(updated.reducedDebugInfo());
        assertTrue(updated.showDeathScreen());
        assertFalse(updated.doLimitedCrafting());
        assertEquals("spawn", updated.commonSpawnInfo());
        assertTrue(updated.enforcesSecureChat());
    }

    @Test
    void returnsNullWhenOnlineModeIsAlreadyTrue() throws Exception {
        SampleLoginPacket alreadyOnline = new SampleLoginPacket(
                1, false, Set.of(), 20, 10, 10,
                false, true, false, "spawn", true, false
        );

        assertNull(LoginPacketRecordUpdater.enableOnlineModeOnRecord(alreadyOnline));
    }

    @Test
    void fallsBackToFifthBooleanComponentWhenFieldNameDiffers() throws Exception {
        ObfuscatedLikeLoginPacket original = new ObfuscatedLikeLoginPacket(7, false, false, true, false, false, true);

        Object updatedObj = LoginPacketRecordUpdater.enableOnlineModeOnRecord(original);
        assertInstanceOf(ObfuscatedLikeLoginPacket.class, updatedObj);
        ObfuscatedLikeLoginPacket updated = (ObfuscatedLikeLoginPacket) updatedObj;

        assertTrue(updated.b4());
        assertFalse(updated.b0());
        assertFalse(updated.b1());
        assertTrue(updated.b2());
        assertFalse(updated.b3());
        assertTrue(updated.b5());
    }
}

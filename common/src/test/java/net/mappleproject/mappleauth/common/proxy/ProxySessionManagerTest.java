package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.mojang.MojangService;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ProxySessionManagerTest {

    private static final String SPOOF_MSG = "Official {player} blocked";
    private static final String THROTTLE_MSG = "Throttled";

    @Test
    void lockedOfficialRequiresOnlineEncryptionWhenClientV3Spoofs() {
        UUID crackV3 = UUID.nameUUIDFromBytes("OfflinePlayer:Notch".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision crackBlocked = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                crackV3,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, crackBlocked.action());
        assertEquals("Official Notch blocked", crackBlocked.denyReason());

        UUID officialV4 = UUID.randomUUID();
        ProxySessionManager.PreLoginDecision officialAllowed = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                officialV4,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, officialAllowed.action());
        assertEquals(AccountType.OFFICIAL, officialAllowed.accountType());
    }

    @Test
    void lockedOfficialWithNullPreLoginUuidStillForcesMojangOnlineEncryption() {
        ProxySessionManager.PreLoginDecision decision = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Notch",
                null,
                true,
                MojangService.MojangLookupResult.unavailable(),
                true,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, decision.action());
        assertEquals(AccountType.OFFICIAL, decision.accountType());
    }

    @Test
    void mojangOfficialProfileSplitsOnlineVsFlaggedCrackAndStrictSpoofKick() {
        UUID mojangUuid = UUID.randomUUID();
        MojangService.MojangLookupResult lookup = MojangService.MojangLookupResult.official(mojangUuid);

        ProxySessionManager.PreLoginDecision online = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", mojangUuid, false, lookup, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, online.action());
        assertEquals(AccountType.OFFICIAL, online.accountType());
        assertFalse(online.flaggedOfficial());

        UUID crackV3 = UUID.nameUUIDFromBytes("OfflinePlayer:Steve".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision flaggedCrack = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", crackV3, false, lookup, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, flaggedCrack.action());
        assertEquals(AccountType.CRACK, flaggedCrack.accountType());
        assertTrue(flaggedCrack.flaggedOfficial());

        ProxySessionManager.PreLoginDecision strictBlocked = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Steve", crackV3, false, lookup, false, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, strictBlocked.action());
        assertEquals("Official Steve blocked", strictBlocked.denyReason());
    }

    @Test
    void mojangUnavailableNeverDowngradesV4ClaimToCrackAndRespectsAllowCracked() {
        UUID v4Uuid = UUID.randomUUID();
        MojangService.MojangLookupResult unavailable = MojangService.MojangLookupResult.unavailable();

        ProxySessionManager.PreLoginDecision v4Protected = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v4Uuid, false, unavailable, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_ONLINE_MODE, v4Protected.action());

        UUID v3Uuid = UUID.nameUUIDFromBytes("OfflinePlayer:Alex".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision v3Fallback = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v3Uuid, false, unavailable, true, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, v3Fallback.action());

        ProxySessionManager.PreLoginDecision v3DeniedWhenStrict = ProxySessionManager.evaluateJavaPreLoginDecision(
                "Alex", v3Uuid, false, unavailable, false, SPOOF_MSG, THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.DENY, v3DeniedWhenStrict.action());
        assertEquals(THROTTLE_MSG, v3DeniedWhenStrict.denyReason());
    }

    @Test
    void mojangNotFoundRoutesToOfflineCrack() {
        UUID v3Uuid = UUID.nameUUIDFromBytes("OfflinePlayer:CrackUser".getBytes(StandardCharsets.UTF_8));
        ProxySessionManager.PreLoginDecision crack = ProxySessionManager.evaluateJavaPreLoginDecision(
                "CrackUser",
                v3Uuid,
                false,
                MojangService.MojangLookupResult.notFound(),
                false,
                SPOOF_MSG,
                THROTTLE_MSG
        );
        assertEquals(ProxySessionManager.PreLoginAction.ALLOW_OFFLINE_MODE, crack.action());
        assertEquals(AccountType.CRACK, crack.accountType());
        assertFalse(crack.flaggedOfficial());
    }
}

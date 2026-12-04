package net.mappleproject.mappleauth.floodgate;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class FloodgateSecurityTest {

    @Test
    void bedrockUsernameMustReturnFalseWhenFloodgateNotInstalled() {
        assertFalse(FloodgateService.isBedrockUsername(false, ".", ".Notch"),
                "Dot-prefixed username must not be treated as Bedrock when Floodgate is absent");
        assertFalse(FloodgateService.isBedrockUsername(false, ".", ".Admin"));
        assertFalse(FloodgateService.isBedrockUsername(false, ".", "Steve"));
    }

    @Test
    void bedrockUsernameMatchesPrefixOnlyWhenFloodgateInstalled() {
        assertTrue(FloodgateService.isBedrockUsername(true, ".", ".BedrockPlayer"));
        assertFalse(FloodgateService.isBedrockUsername(true, ".", "JavaPlayer"));
        assertFalse(FloodgateService.isBedrockUsername(true, ".", null));
        assertFalse(FloodgateService.isBedrockUsername(true, ".", ""));
    }

    @Test
    void verifiedBedrockIdentityRequiresFloodgateInstalledAndApiOrIdMatch() {
        assertFalse(FloodgateService.isVerifiedBedrockIdentity(false, true, true),
                "Cannot verify Bedrock identity if Floodgate plugin is not installed");
        assertFalse(FloodgateService.isVerifiedBedrockIdentity(true, false, false),
                "String prefix alone without Floodgate API/ID proof must not grant Bedrock status");
        assertTrue(FloodgateService.isVerifiedBedrockIdentity(true, true, false));
        assertTrue(FloodgateService.isVerifiedBedrockIdentity(true, false, true));
    }

    @Test
    void sjbIsDisabledWhenFloodgateIsAbsent() {
        assertFalse(FloodgateService.isSjbAvailable(false));
        assertTrue(FloodgateService.isSjbAvailable(true));
    }
}

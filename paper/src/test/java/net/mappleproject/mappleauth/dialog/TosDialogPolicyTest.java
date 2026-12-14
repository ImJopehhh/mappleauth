package net.mappleproject.mappleauth.dialog;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TosDialogPolicyTest {

    @Test
    void showsTosOnlyForUnregisteredFlaggedCrackedWhoHaveNotAcceptedYet() {
        assertTrue(TosDialogPolicy.shouldShowTos(false, false, true, true));

        // Registered accounts (/login or auto-login) must NEVER see ToS again
        assertFalse(TosDialogPolicy.shouldShowTos(true, false, true, true));
        assertFalse(TosDialogPolicy.shouldShowTos(true, true, true, true));

        // Already accepted ToS or not flagged official or feature disabled
        assertFalse(TosDialogPolicy.shouldShowTos(false, true, true, true));
        assertFalse(TosDialogPolicy.shouldShowTos(false, false, false, true));
        assertFalse(TosDialogPolicy.shouldShowTos(false, false, true, false));
    }

    @Test
    void warnsOnlyForUnregisteredUnacceptedFlaggedCrackedAccounts() {
        assertTrue(TosDialogPolicy.shouldWarnOfficialUsernameSpoof(false, false, true));
        assertFalse(TosDialogPolicy.shouldWarnOfficialUsernameSpoof(true, false, true));
        assertFalse(TosDialogPolicy.shouldWarnOfficialUsernameSpoof(false, true, true));
        assertFalse(TosDialogPolicy.shouldWarnOfficialUsernameSpoof(false, false, false));
    }
}

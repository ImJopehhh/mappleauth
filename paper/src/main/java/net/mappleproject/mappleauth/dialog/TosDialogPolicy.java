package net.mappleproject.mappleauth.dialog;

/**
 * Policy determining when the Official Username Notice (ToS Agreement) dialog is shown.
 */
public final class TosDialogPolicy {

    private TosDialogPolicy() {
    }

    /**
     * ToS agreement applies strictly to unregistered Cracked accounts using an Official username
     * who have not yet accepted the notice. Registered accounts (login or auto-login) never see it again.
     */
    public static boolean shouldShowTos(
            boolean isRegistered,
            boolean tosAccepted,
            boolean isFlaggedOfficial,
            boolean dialogEnabled
    ) {
        return dialogEnabled && isFlaggedOfficial && !isRegistered && !tosAccepted;
    }

    /**
     * Logs the official-username warning only when the account is unregistered
     * and has not yet accepted ToS.
     */
    public static boolean shouldWarnOfficialUsernameSpoof(
            boolean isRegistered,
            boolean tosAccepted,
            boolean isFlaggedOfficial
    ) {
        return isFlaggedOfficial && !isRegistered && !tosAccepted;
    }
}

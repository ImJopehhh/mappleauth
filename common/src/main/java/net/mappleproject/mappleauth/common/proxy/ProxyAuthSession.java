package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.bridge.BridgeAuthState;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.model.AccountType;

import java.util.Objects;
import java.util.UUID;

/**
 * Per-connection proxy authentication state tracked from PostLogin through Disconnect.
 */
public final class ProxyAuthSession {

    private final UUID playerUuid;
    private final String username;
    private final String ip;
    private final AccountType accountType;
    private volatile boolean authenticated;
    private volatile boolean registered;
    private final boolean flaggedOfficial;
    private final boolean sjbLinked;
    private final String linkedJavaName;
    private final String bedrockGamertag;
    private final boolean hideInventory;

    private volatile int failedAttempts;
    private volatile CancellableTask timeoutTask;
    private volatile CancellableTask reminderTask;
    private volatile boolean inConfigDialog;
    private volatile boolean configDialogAuthenticated;
    private volatile boolean configDialogAutoSendPending;

    public ProxyAuthSession(
            UUID playerUuid,
            String username,
            String ip,
            AccountType accountType,
            boolean authenticated,
            boolean registered,
            boolean flaggedOfficial,
            boolean sjbLinked,
            String linkedJavaName,
            String bedrockGamertag
    ) {
        this(playerUuid, username, ip, accountType, authenticated, registered, flaggedOfficial,
                sjbLinked, linkedJavaName, bedrockGamertag, false);
    }

    public ProxyAuthSession(
            UUID playerUuid,
            String username,
            String ip,
            AccountType accountType,
            boolean authenticated,
            boolean registered,
            boolean flaggedOfficial,
            boolean sjbLinked,
            String linkedJavaName,
            String bedrockGamertag,
            boolean hideInventory
    ) {
        this.playerUuid = Objects.requireNonNull(playerUuid, "playerUuid");
        this.username = Objects.requireNonNull(username, "username");
        this.ip = ip != null ? ip : "127.0.0.1";
        this.accountType = Objects.requireNonNull(accountType, "accountType");
        this.authenticated = authenticated;
        this.registered = registered;
        this.flaggedOfficial = flaggedOfficial;
        this.sjbLinked = sjbLinked;
        this.linkedJavaName = linkedJavaName;
        this.bedrockGamertag = bedrockGamertag;
        this.hideInventory = hideInventory;
    }

    public UUID getPlayerUuid() {
        return playerUuid;
    }

    public String getUsername() {
        return username;
    }

    public String getIp() {
        return ip;
    }

    public AccountType getAccountType() {
        return accountType;
    }

    public boolean isAuthenticated() {
        return authenticated;
    }

    public void setAuthenticated(boolean authenticated) {
        this.authenticated = authenticated;
    }

    public boolean isRegistered() {
        return registered;
    }

    public void setRegistered(boolean registered) {
        this.registered = registered;
    }

    public boolean isFlaggedOfficial() {
        return flaggedOfficial;
    }

    public boolean isSjbLinked() {
        return sjbLinked;
    }

    public String getLinkedJavaName() {
        return linkedJavaName;
    }

    public String getBedrockGamertag() {
        return bedrockGamertag;
    }

    public synchronized int incrementFailedAttempts() {
        return ++failedAttempts;
    }

    public synchronized void resetFailedAttempts() {
        this.failedAttempts = 0;
    }

    public synchronized void setLimboTasks(CancellableTask timeoutTask, CancellableTask reminderTask) {
        cancelTasks();
        this.timeoutTask = timeoutTask;
        this.reminderTask = reminderTask;
    }

    public synchronized void cancelTasks() {
        CancellableTask.cancelQuietly(timeoutTask);
        CancellableTask.cancelQuietly(reminderTask);
        this.timeoutTask = null;
        this.reminderTask = null;
    }

    public boolean isInConfigDialog() {
        return inConfigDialog;
    }

    public void setInConfigDialog(boolean inConfigDialog) {
        this.inConfigDialog = inConfigDialog;
    }

    public boolean isConfigDialogAuthenticated() {
        return configDialogAuthenticated;
    }

    public synchronized void markAuthenticatedViaConfigDialog() {
        this.inConfigDialog = false;
        this.configDialogAuthenticated = true;
        this.configDialogAutoSendPending = true;
        setAuthenticated(true);
        cancelTasks();
    }

    public synchronized boolean consumeConfigDialogAutoSend() {
        if (!configDialogAutoSendPending) {
            return false;
        }
        configDialogAutoSendPending = false;
        return true;
    }

    public BridgeAuthState toBridgeAuthState() {
        return new BridgeAuthState(
                playerUuid,
                username,
                accountType,
                authenticated,
                registered,
                flaggedOfficial,
                sjbLinked,
                linkedJavaName,
                bedrockGamertag,
                ip,
                hideInventory
        );
    }
}

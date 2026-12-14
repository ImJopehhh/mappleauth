package net.mappleproject.mappleauth.model;

import java.sql.Timestamp;
import java.util.UUID;

public class AuthPlayer {

    private final UUID uuid;
    private final String username;
    private AccountType accountType;
    private String passwordHash;
    private boolean officialLocked;
    private String bedrockXuid;
    private Timestamp sessionExpiry;
    private Timestamp firstLogin;
    private Timestamp lastLogin;
    private String lastIp;
    private boolean tosAccepted;

    public AuthPlayer(UUID uuid, String username, AccountType accountType, Timestamp firstLogin, Timestamp lastLogin, String lastIp) {
        this(uuid, username, accountType, null, false, null, null, firstLogin, lastLogin, lastIp, false);
    }

    public AuthPlayer(UUID uuid, String username, AccountType accountType, String passwordHash,
                      boolean officialLocked, String bedrockXuid, Timestamp sessionExpiry,
                      Timestamp firstLogin, Timestamp lastLogin, String lastIp) {
        this(uuid, username, accountType, passwordHash, officialLocked, bedrockXuid, sessionExpiry,
                firstLogin, lastLogin, lastIp, false);
    }

    public AuthPlayer(UUID uuid, String username, AccountType accountType, String passwordHash,
                      boolean officialLocked, String bedrockXuid, Timestamp sessionExpiry,
                      Timestamp firstLogin, Timestamp lastLogin, String lastIp, boolean tosAccepted) {
        this.uuid = uuid;
        this.username = username;
        this.accountType = accountType;
        this.passwordHash = passwordHash;
        this.officialLocked = officialLocked;
        this.bedrockXuid = bedrockXuid;
        this.sessionExpiry = sessionExpiry;
        this.firstLogin = firstLogin;
        this.lastLogin = lastLogin;
        this.lastIp = lastIp;
        this.tosAccepted = tosAccepted;
    }

    public UUID getUuid() {
        return uuid;
    }

    public String getUsername() {
        return username;
    }

    public AccountType getAccountType() {
        return accountType;
    }

    public void setAccountType(AccountType accountType) {
        this.accountType = accountType;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public boolean isOfficialLocked() {
        return officialLocked || accountType == AccountType.OFFICIAL;
    }

    public void setOfficialLocked(boolean officialLocked) {
        this.officialLocked = officialLocked;
    }

    public String getBedrockXuid() {
        return bedrockXuid;
    }

    public void setBedrockXuid(String bedrockXuid) {
        this.bedrockXuid = bedrockXuid;
    }

    public Timestamp getSessionExpiry() {
        return sessionExpiry;
    }

    public void setSessionExpiry(Timestamp sessionExpiry) {
        this.sessionExpiry = sessionExpiry;
    }

    public Timestamp getFirstLogin() {
        return firstLogin;
    }

    public void setFirstLogin(Timestamp firstLogin) {
        this.firstLogin = firstLogin;
    }

    public Timestamp getLastLogin() {
        return lastLogin;
    }

    public void setLastLogin(Timestamp lastLogin) {
        this.lastLogin = lastLogin;
    }

    public String getLastIp() {
        return lastIp;
    }

    public void setLastIp(String lastIp) {
        this.lastIp = lastIp;
    }

    public boolean isOfficial() {
        return accountType == AccountType.OFFICIAL;
    }

    public boolean isTosAccepted() {
        return tosAccepted;
    }

    public void setTosAccepted(boolean tosAccepted) {
        this.tosAccepted = tosAccepted;
    }

    public boolean isBedrock() {
        return accountType == AccountType.BEDROCK;
    }

    public boolean isRegistered() {
        return (accountType == AccountType.CRACK && passwordHash != null && !passwordHash.isEmpty())
                || accountType == AccountType.OFFICIAL
                || accountType == AccountType.BEDROCK;
    }

    public boolean isSessionActive(String currentIp) {
        if (currentIp == null || lastIp == null || !currentIp.equals(lastIp)) {
            return false;
        }
        if (sessionExpiry == null) {
            return false;
        }
        return System.currentTimeMillis() < sessionExpiry.getTime();
    }

    @Deprecated
    public boolean isPremium() {
        return isOfficial();
    }
}

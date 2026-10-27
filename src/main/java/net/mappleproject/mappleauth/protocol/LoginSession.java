package net.mappleproject.mappleauth.protocol;

import net.mappleproject.mappleauth.model.AccountType;

import java.util.UUID;

public class LoginSession {

    private final String username;
    private byte[] verifyToken;
    private boolean officialCandidate;
    private boolean authenticated;
    private AccountType accountType = AccountType.CRACK;
    private UUID onlineUuid;
    private String exactName;
    private String texturesValue;
    private String texturesSignature;
    private boolean flaggedCrackedUsingOfficial;

    private final long creationTime;

    public LoginSession(String username) {
        this.username = username;
        this.creationTime = System.currentTimeMillis();
    }

    public long getCreationTime() {
        return creationTime;
    }

    public boolean isExpired(long maxAgeMillis) {
        return (System.currentTimeMillis() - creationTime) > maxAgeMillis;
    }

    public boolean isFlaggedCrackedUsingOfficial() {
        return flaggedCrackedUsingOfficial;
    }

    public void setFlaggedCrackedUsingOfficial(boolean flaggedCrackedUsingOfficial) {
        this.flaggedCrackedUsingOfficial = flaggedCrackedUsingOfficial;
    }

    public String getUsername() {
        return username;
    }

    public byte[] getVerifyToken() {
        return verifyToken;
    }

    public void setVerifyToken(byte[] verifyToken) {
        this.verifyToken = verifyToken;
    }

    public boolean isOfficialCandidate() {
        return officialCandidate;
    }

    public void setOfficialCandidate(boolean officialCandidate) {
        this.officialCandidate = officialCandidate;
    }

    public boolean isAuthenticated() {
        return authenticated;
    }

    public void setAuthenticated(boolean authenticated) {
        this.authenticated = authenticated;
    }

    public AccountType getAccountType() {
        return accountType;
    }

    public void setAccountType(AccountType accountType) {
        this.accountType = accountType;
    }

    public UUID getOnlineUuid() {
        return onlineUuid;
    }

    public void setOnlineUuid(UUID onlineUuid) {
        this.onlineUuid = onlineUuid;
    }

    public String getExactName() {
        return exactName;
    }

    public void setExactName(String exactName) {
        this.exactName = exactName;
    }

    public String getTexturesValue() {
        return texturesValue;
    }

    public void setTexturesValue(String texturesValue) {
        this.texturesValue = texturesValue;
    }

    public String getTexturesSignature() {
        return texturesSignature;
    }

    public void setTexturesSignature(String texturesSignature) {
        this.texturesSignature = texturesSignature;
    }
}

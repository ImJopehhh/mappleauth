package net.mapple.auth.protocol;

import net.mapple.auth.model.AccountType;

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

    public LoginSession(String username) {
        this.username = username;
    }

    public boolean isFlaggedCrackedUsingOfficial() {
        return flaggedCrackedUsingOfficial;
    }

    public void setFlaggedCrackedUsingOfficial(boolean flaggedCrackedUsingOfficial) {
        this.flaggedCrackedUsingOfficial = flaggedCrackedUsingOfficial;
    }

    @Deprecated
    public boolean isFlaggedCrackedUsingPremium() {
        return isFlaggedCrackedUsingOfficial();
    }

    @Deprecated
    public void setFlaggedCrackedUsingPremium(boolean flagged) {
        setFlaggedCrackedUsingOfficial(flagged);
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

    @Deprecated
    public boolean isPremiumCandidate() {
        return isOfficialCandidate();
    }

    @Deprecated
    public void setPremiumCandidate(boolean candidate) {
        setOfficialCandidate(candidate);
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

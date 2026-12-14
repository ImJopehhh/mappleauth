package net.mappleproject.mappleauth.common.bridge;

import net.mappleproject.mappleauth.model.AccountType;

import java.util.UUID;

public record BridgeAuthState(
        UUID playerUuid,
        String username,
        AccountType accountType,
        boolean authenticated,
        boolean registered,
        boolean flaggedOfficial,
        boolean sjbLinked,
        String linkedJavaName,
        String bedrockGamertag,
        String realIp,
        boolean hideInventory
) {
    public BridgeAuthState(
            UUID playerUuid,
            String username,
            AccountType accountType,
            boolean authenticated,
            boolean registered,
            boolean flaggedOfficial,
            boolean sjbLinked,
            String linkedJavaName,
            String bedrockGamertag,
            String realIp
    ) {
        this(playerUuid, username, accountType, authenticated, registered, flaggedOfficial,
                sjbLinked, linkedJavaName, bedrockGamertag, realIp, false);
    }
}

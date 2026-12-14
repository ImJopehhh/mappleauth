package net.mappleproject.mappleauth.protocol;

import net.mappleproject.mappleauth.model.AccountType;

import java.util.Locale;
import java.util.UUID;

/**
 * Controls whether {@code ClientboundLoginPacket.onlineMode} is rewritten to {@code true}
 * so the Minecraft client renders player head icons in the Tab List on {@code online-mode=false} servers.
 */
public enum TabHeadsMode {
    ALL,
    OFFICIAL_ONLY,
    DISABLED;

    public static TabHeadsMode fromConfig(String raw) {
        if (raw == null || raw.isBlank()) {
            return OFFICIAL_ONLY;
        }
        return switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "ALL" -> ALL;
            case "DISABLED", "OFF", "NONE", "FALSE" -> DISABLED;
            case "OFFICIAL_ONLY", "OFFICIAL" -> OFFICIAL_ONLY;
            default -> OFFICIAL_ONLY;
        };
    }

    public boolean shouldEnableOnlineMode(AccountType sessionAccountType, UUID playerUuid, boolean isBedrockPlayer) {
        return switch (this) {
            case DISABLED -> false;
            case ALL -> true;
            case OFFICIAL_ONLY -> {
                if (isBedrockPlayer) {
                    yield false;
                }
                if (sessionAccountType != null) {
                    yield sessionAccountType == AccountType.OFFICIAL;
                }
                yield playerUuid != null && playerUuid.version() == 4;
            }
        };
    }
}

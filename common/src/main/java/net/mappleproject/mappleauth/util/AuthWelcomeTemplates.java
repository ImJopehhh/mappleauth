package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.model.AccountType;

import java.util.List;

/**
 * Shared authentication welcome UI definitions across Paper, Velocity, and BungeeCord.
 * Uses Bedrock-safe solid legacy colors for Geyser/Floodgate players and RGB gradients for Java.
 */
public final class AuthWelcomeTemplates {

    public record WelcomeItem(String label, String valueMiniMessage) {
    }

    public record WelcomeCard(
            String title,
            String subtitle,
            String actionBar,
            String cardHeader,
            List<WelcomeItem> items,
            boolean levelUpSound
    ) {
    }

    private AuthWelcomeTemplates() {
    }

    private static String safeName(String playerName) {
        return (playerName != null && !playerName.isBlank()) ? playerName : "Player";
    }

    private static String buildTitle(String text, boolean bedrock) {
        return bedrock
                ? "<gold><b>" + text + "</b></gold>"
                : "<gradient:#f5af19:#e17055><b>" + text + "</b></gradient>";
    }

    private static String buildActionBar(String playerName) {
        return "<gray>Welcome, <gold><b>" + safeName(playerName) + "</b></gold> <dark_gray>•</dark_gray> <green>Authentication complete</green></gray>";
    }

    private static WelcomeItem playerItem(String playerName) {
        return new WelcomeItem("Player", "<white><b>" + safeName(playerName) + "</b></white>");
    }

    public static WelcomeCard official(String playerName) {
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", false),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.OFFICIAL) + "</gray>",
                buildActionBar(playerName),
                "OFFICIAL AUTHENTICATION",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.OFFICIAL))
                ),
                false
        );
    }

    public static WelcomeCard bedrock(String playerName) {
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", true),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.BEDROCK) + "</gray>",
                buildActionBar(playerName),
                "BEDROCK AUTHENTICATION",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.BEDROCK))
                ),
                false
        );
    }

    public static WelcomeCard linkedBedrock(String playerName, String bedrockGamertag, String linkedJavaName) {
        String safeTag = bedrockGamertag != null ? bedrockGamertag : safeName(playerName);
        String safeJava = linkedJavaName != null ? linkedJavaName : "";
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", true),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.BEDROCK) + " <dark_gray>•</dark_gray> <gold><b>" + safeJava + "</b></gold></gray>",
                buildActionBar(playerName),
                "SYNCHRONIZED IDENTITY",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Bedrock Gamertag", "<green>" + safeTag + "</green>"),
                        new WelcomeItem("Linked Java Profile", "<yellow><b>" + safeJava + "</b></yellow>"),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.BEDROCK))
                ),
                false
        );
    }

    public static WelcomeCard crackedAutoLogin(String playerName, boolean bedrock) {
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", bedrock),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.CRACK) + " <dark_gray>•</dark_gray> <green>Auto-Login</green></gray>",
                buildActionBar(playerName),
                "AUTO-LOGIN SESSION",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.CRACK)),
                        new WelcomeItem("Session", "<gray>Type <yellow><b>/logout</b></yellow> to end session.</gray>")
                ),
                true
        );
    }

    public static WelcomeCard crackedLogin(String playerName, boolean bedrock) {
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", bedrock),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.CRACK) + " <dark_gray>•</dark_gray> <green>Logged In</green></gray>",
                buildActionBar(playerName),
                "LOGIN SUCCESSFUL",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.CRACK)),
                        new WelcomeItem("Session", "<gray>Type <yellow><b>/logout</b></yellow> to end session.</gray>")
                ),
                true
        );
    }

    public static WelcomeCard crackedRegister(String playerName, boolean bedrock) {
        return new WelcomeCard(
                buildTitle("AUTHENTICATED", bedrock),
                "<gray>Status: " + ChatUI.formatAccountType(AccountType.CRACK) + " <dark_gray>•</dark_gray> <green>Registered</green></gray>",
                buildActionBar(playerName),
                "REGISTRATION SUCCESSFUL",
                List.of(
                        playerItem(playerName),
                        new WelcomeItem("Account Type", ChatUI.formatAccountType(AccountType.CRACK)),
                        new WelcomeItem("Session", "<gray>Type <yellow><b>/logout</b></yellow> to end session.</gray>")
                ),
                true
        );
    }

    public static void sendToPlatformPlayer(PlatformPlayer player, WelcomeCard card) {
        if (player == null || card == null) {
            return;
        }
        player.showTitleMiniMessage(card.title(), card.subtitle(), 1000, 3500, 1000);
        if (card.actionBar() != null && !card.actionBar().isEmpty()) {
            player.sendActionBarMiniMessage(card.actionBar());
        }
        ChatUI.sendHeader(player, "MAPPLEAUTH", card.cardHeader());
        for (WelcomeItem item : card.items()) {
            ChatUI.sendItem(player, item.label(), item.valueMiniMessage());
        }
        ChatUI.sendFooter(player);
    }
}

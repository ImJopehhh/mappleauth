package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AuthWelcomeTemplatesTest {

    @Test
    void allWelcomeCardsIncludePlayerNameInActionBarAndCardWithoutUuidOrMojangVerified() {
        String player = "Joselyz";
        List<AuthWelcomeTemplates.WelcomeCard> cards = List.of(
                AuthWelcomeTemplates.official(player),
                AuthWelcomeTemplates.bedrock(player),
                AuthWelcomeTemplates.linkedBedrock(player, ".Joselyz", "JoselyzJava"),
                AuthWelcomeTemplates.crackedAutoLogin(player, false),
                AuthWelcomeTemplates.crackedLogin(player, false),
                AuthWelcomeTemplates.crackedRegister(player, false)
        );

        for (AuthWelcomeTemplates.WelcomeCard card : cards) {
            assertTrue(card.title().contains("AUTHENTICATED"), "Expected AUTHENTICATED title in " + card.cardHeader());
            assertFalse(card.subtitle().contains("("), "Subtitle must not contain parentheses: " + card.subtitle());
            assertFalse(card.subtitle().contains("Mojang"), "Subtitle must not repeat Mojang: " + card.subtitle());
            assertFalse(card.subtitle().contains("Xbox Live"), "Subtitle must not repeat Xbox Live: " + card.subtitle());
            assertFalse(card.subtitle().contains("Verified"), "Subtitle must not include Verified: " + card.subtitle());
            assertTrue(card.actionBar().contains(player), "ActionBar must show player name in " + card.cardHeader());
            assertFalse(card.items().isEmpty());
            assertEquals("Player", card.items().get(0).label(), "First card line must show Player");
            assertTrue(card.items().get(0).valueMiniMessage().contains(player));

            for (AuthWelcomeTemplates.WelcomeItem item : card.items()) {
                assertFalse(item.label().toUpperCase().contains("UUID"),
                        "Welcome card " + card.cardHeader() + " must not spill UUID label: " + item.label());
                assertFalse(item.label().equalsIgnoreCase("Authentication"),
                        "Welcome card must not include redundant Authentication line");
                assertFalse(item.label().equalsIgnoreCase("Platform Guard"),
                        "Welcome card must not include Platform Guard slop label");
                assertFalse(item.valueMiniMessage().contains("(") || item.valueMiniMessage().contains(")"),
                        "Welcome card item must not contain parentheses: " + item.valueMiniMessage());
                assertFalse(item.valueMiniMessage().contains("Mojang") || item.valueMiniMessage().contains("Microsoft"),
                        "Welcome card must not repeat Mojang/Microsoft: " + item.valueMiniMessage());
                assertFalse(item.valueMiniMessage().contains("Xbox Live") || item.valueMiniMessage().contains("Floodgate Client"),
                        "Welcome card must not contain repetitive platform text: " + item.valueMiniMessage());
            }
        }
    }

    @Test
    void bedrockWelcomeCardsNeverUseGradientsOrHexColors() {
        String player = "Joselyz";
        List<AuthWelcomeTemplates.WelcomeCard> bedrockCards = List.of(
                AuthWelcomeTemplates.bedrock(player),
                AuthWelcomeTemplates.linkedBedrock(player, "reknah8402", "Joselyz"),
                AuthWelcomeTemplates.crackedAutoLogin(player, true),
                AuthWelcomeTemplates.crackedLogin(player, true),
                AuthWelcomeTemplates.crackedRegister(player, true)
        );

        for (AuthWelcomeTemplates.WelcomeCard card : bedrockCards) {
            assertFalse(card.title().contains("<gradient:"), "Bedrock title must not use gradient: " + card.title());
            assertFalse(card.title().contains("<color:#"), "Bedrock title must not use hex color: " + card.title());
            assertFalse(card.subtitle().contains("<gradient:"), "Bedrock subtitle must not use gradient: " + card.subtitle());
            assertFalse(card.subtitle().contains("<color:#"), "Bedrock subtitle must not use hex color: " + card.subtitle());
            assertFalse(card.actionBar().contains("<gradient:"), "Bedrock actionBar must not use gradient: " + card.actionBar());
            assertFalse(card.actionBar().contains("<color:#"), "Bedrock actionBar must not use hex color: " + card.actionBar());
        }
    }
}

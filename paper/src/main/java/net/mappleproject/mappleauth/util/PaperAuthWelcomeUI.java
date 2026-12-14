package net.mappleproject.mappleauth.util;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.title.Title;
import org.bukkit.Sound;
import org.bukkit.entity.Player;

import java.time.Duration;

/**
 * Renders {@link AuthWelcomeTemplates.WelcomeCard} consistently on Paper servers.
 */
public final class PaperAuthWelcomeUI {

    private static final MiniMessage MM = MiniMessage.miniMessage();

    private PaperAuthWelcomeUI() {
    }

    public static void showOfficialWelcome(Player player) {
        render(player, AuthWelcomeTemplates.official(player.getName()));
    }

    public static void showBedrockWelcome(Player player) {
        render(player, AuthWelcomeTemplates.bedrock(player.getName()));
    }

    public static void showLinkedBedrockWelcome(Player player, String bedrockGamertag, String linkedJavaName) {
        render(player, AuthWelcomeTemplates.linkedBedrock(player.getName(), bedrockGamertag, linkedJavaName));
    }

    public static void showCrackedAutoLoginWelcome(Player player) {
        render(player, AuthWelcomeTemplates.crackedAutoLogin(player.getName(), PaperChatUI.isBedrockAudience(player)));
    }

    public static void showCrackedLoginWelcome(Player player) {
        render(player, AuthWelcomeTemplates.crackedLogin(player.getName(), PaperChatUI.isBedrockAudience(player)));
    }

    public static void showCrackedRegisterWelcome(Player player) {
        render(player, AuthWelcomeTemplates.crackedRegister(player.getName(), PaperChatUI.isBedrockAudience(player)));
    }

    public static void render(Player player, AuthWelcomeTemplates.WelcomeCard card) {
        if (player == null || card == null) {
            return;
        }
        Title.Times times = Title.Times.times(Duration.ofSeconds(1), Duration.ofSeconds(4), Duration.ofSeconds(1));
        Component title = MM.deserialize(card.title());
        Component sub = MM.deserialize(card.subtitle());
        player.showTitle(Title.title(title, sub, times));
        if (card.actionBar() != null && !card.actionBar().isEmpty()) {
            player.sendActionBar(MM.deserialize(card.actionBar()));
        }
        Sound sound = card.levelUpSound() ? Sound.ENTITY_PLAYER_LEVELUP : Sound.UI_TOAST_CHALLENGE_COMPLETE;
        player.playSound(player.getLocation(), sound, 1.0f, 1.2f);

        PaperChatUI.sendHeader(player, "MAPPLEAUTH", card.cardHeader());
        for (AuthWelcomeTemplates.WelcomeItem item : card.items()) {
            PaperChatUI.sendItem(player, item.label(), item.valueMiniMessage());
        }
        PaperChatUI.sendFooter(player);
    }
}

package net.mappleproject.mappleauth.bungee;

import net.md_5.bungee.api.chat.BaseComponent;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BungeeMiniMessageTest {

    @Test
    void convertsGradientsColorsTagsAndNewlinesWithoutLeakingMarkup() {
        String input = "<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient> <dark_gray>•</dark_gray> " +
                "<color:#2ed573><b>SUCCESS:</b></color> <white>Welcome!</white><newline><yellow>/login <password></yellow>";

        BaseComponent[] components = BungeeMiniMessage.toComponents(input);
        assertNotNull(components);
        assertTrue(components.length > 0);

        String plain = BaseComponent.toPlainText(components);
        assertTrue(plain.contains("MAPPLEAUTH"), plain);
        assertTrue(plain.contains("SUCCESS:"), plain);
        assertTrue(plain.contains("Welcome!"), plain);
        assertTrue(plain.contains("\n"), plain);
        assertTrue(plain.contains("/login <password>"), "Literal placeholders inside text must survive: " + plain);
        assertFalse(plain.contains("<gradient"), "Markup tags must be stripped: " + plain);
        assertFalse(plain.contains("<newline>"), "Newline tag must be converted: " + plain);
    }
}

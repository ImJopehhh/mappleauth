package net.mappleproject.mappleauth.util;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ChatUiFormatTest {

    @Test
    void chatUiRespectsStrictColonAndChevronRules() {
        List<String> captured = new ArrayList<>();
        org.bukkit.command.CommandSender sender = (org.bukkit.command.CommandSender) Proxy.newProxyInstance(
                ChatUiFormatTest.class.getClassLoader(),
                new Class<?>[]{org.bukkit.command.CommandSender.class},
                (proxy, method, args) -> {
                    if (method.getName().equals("sendMessage") && args != null && args.length == 1 && args[0] instanceof Component c) {
                        captured.add(PlainTextComponentSerializer.plainText().serialize(c));
                    }
                    return null;
                }
        );

        PaperChatUI.sendItem(sender, "Account Type", "OFFICIAL");
        PaperChatUI.sendSuccess(sender, "ToS agreement accepted.");
        PaperChatUI.sendWarning(sender, "Please check the box.");

        assertEquals("  » Account Type: OFFICIAL", captured.get(0));
        assertFalse(captured.get(0).contains(" : "), "Must obey Strict Colon Rule");
        assertEquals("» SUCCESS: ToS agreement accepted.", captured.get(1));
        assertEquals("» WARNING: Please check the box.", captured.get(2));
    }

    @Test
    void bedrockFormattingAvoidsGradientsAndHexColors() {
        String header = ChatUI.formatHeaderTitle("MAPPLEAUTH", "SYNCHRONIZED IDENTITY", true);
        String item = ChatUI.formatItem("Player", "<white><b>Joselyz</b></white>", true);
        String success = ChatUI.formatSuccess("Login successful!", true);
        String error = ChatUI.formatError("Invalid password!", true);
        String warning = ChatUI.formatWarning("Check box.", true);
        String info = ChatUI.formatInfo("Session active.", true);

        for (String line : List.of(header, item, success, error, warning, info)) {
            assertFalse(line.contains("<gradient:"), "Bedrock line must not contain gradient: " + line);
            assertFalse(line.contains("<color:#"), "Bedrock line must not contain hex color: " + line);
        }
        assertTrue(header.contains("<gold><b>MAPPLEAUTH</b></gold>"));
        assertTrue(header.contains("<white><b>SYNCHRONIZED IDENTITY</b></white>"));
    }

    @Test
    void escapedAngleBracketsRenderLiterallyInMiniMessageWithoutHtmlEntities() {
        var mm = net.kyori.adventure.text.minimessage.MiniMessage.miniMessage();
        String resetCmd = "Player command: <yellow>/resetpassword 8KVEKKJH \\<new> \\<repeat></yellow>";
        String resetDone = "Your password has been reset! Please log in with <yellow><b>/login \\<newpassword></b></yellow>.";

        String plainCmd = PlainTextComponentSerializer.plainText().serialize(mm.deserialize(resetCmd));
        String plainDone = PlainTextComponentSerializer.plainText().serialize(mm.deserialize(resetDone));

        assertEquals("Player command: /resetpassword 8KVEKKJH <new> <repeat>", plainCmd);
        assertEquals("Your password has been reset! Please log in with /login <newpassword>.", plainDone);
        assertFalse(plainCmd.contains("&lt;"));
        assertFalse(plainDone.contains("&lt;"));
    }
}

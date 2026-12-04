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
}

package net.mappleproject.mappleauth.util;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TabCompleteUtilTest {

    @Test
    void filtersByCaseInsensitivePrefixDeduplicatesAndSortsAlphabetically() {
        List<String> commands = List.of("unregister", "password", "lock", "log", "alts", "Lock", "exemptalt");

        assertEquals(List.of("alts", "exemptalt", "lock", "log", "password", "unregister"),
                TabCompleteUtil.filterAndSort(commands, ""));
        assertEquals(List.of("password"),
                TabCompleteUtil.filterAndSort(commands, "pass"));
        assertEquals(List.of("lock", "log"),
                TabCompleteUtil.filterAndSort(commands, "LO"));
        assertEquals(List.of(),
                TabCompleteUtil.filterAndSort(commands, "zzz"));
    }

    @Test
    void showsPlaceholderHintsOnlyWhenInputIsBlankOrStartsWithBracket() {
        assertEquals(List.of("<code>"),
                TabCompleteUtil.hintSuggestions("", "<code>"));
        assertEquals(List.of("<code>"),
                TabCompleteUtil.hintSuggestions("<co", "<code>"));
        assertEquals(List.of(),
                TabCompleteUtil.hintSuggestions("8KVE", "<code>"));
    }
}

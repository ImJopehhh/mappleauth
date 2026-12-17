package net.mappleproject.mappleauth.util;

import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Filters and orders tab-completion suggestions by case-insensitive prefix match.
 */
public final class TabCompleteUtil {

    private TabCompleteUtil() {
    }

    public static List<String> filterAndSort(Collection<String> candidates, String currentInput) {
        if (candidates == null || candidates.isEmpty()) {
            return List.of();
        }
        String prefix = currentInput == null ? "" : currentInput.trim().toLowerCase(Locale.ROOT);
        Set<String> sorted = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (String candidate : candidates) {
            if (candidate == null || candidate.isBlank()) {
                continue;
            }
            String trimmed = candidate.trim();
            if (prefix.isEmpty() || trimmed.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                sorted.add(trimmed);
            }
        }
        return List.copyOf(sorted);
    }

    public static String lastArg(String[] args) {
        if (args == null || args.length == 0) {
            return "";
        }
        String last = args[args.length - 1];
        return last != null ? last : "";
    }
}

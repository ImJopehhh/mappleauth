package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.model.ActivityEventType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Filters and orders tab-completion suggestions by case-insensitive prefix match.
 */
public final class TabCompleteUtil {

    private static final List<String> MAUTH_SUBCOMMANDS = List.of(
            "login", "register", "logout", "changepassword", "resetpassword", "profile", "sync"
    );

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

    /**
     * Suggests usage placeholders (e.g. {@code <code>}, {@code <password>}) only when the
     * current argument is empty or explicitly starts with {@code <} or {@code [},
     * hiding them as soon as real text is typed.
     */
    public static List<String> hintSuggestions(String currentInput, String... hints) {
        if (hints == null || hints.length == 0) {
            return List.of();
        }
        String prefix = currentInput == null ? "" : currentInput.trim().toLowerCase(Locale.ROOT);
        if (!prefix.isEmpty() && !prefix.startsWith("<") && !prefix.startsWith("[")) {
            return List.of();
        }
        List<String> matched = new ArrayList<>();
        for (String hint : hints) {
            if (hint == null || hint.isBlank()) {
                continue;
            }
            String trimmed = hint.trim();
            if (prefix.isEmpty() || trimmed.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                matched.add(trimmed);
            }
        }
        return List.copyOf(matched);
    }

    /**
     * Combines sorted real suggestions (such as online player names) with placeholder hints
     * shown when the current argument is blank or starts with {@code <}/{@code [}.
     */
    public static List<String> filterWithHints(Collection<String> realCandidates, String currentInput, String... hints) {
        List<String> real = filterAndSort(realCandidates, currentInput);
        List<String> hintList = hintSuggestions(currentInput, hints);
        if (hintList.isEmpty()) {
            return real;
        }
        if (real.isEmpty()) {
            return hintList;
        }
        Set<String> combined = new LinkedHashSet<>(real);
        combined.addAll(hintList);
        return List.copyOf(combined);
    }

    /**
     * Shared member command tab-completion logic across Paper, Velocity, and Bungee.
     * Note: {@code /sync} is intentionally excluded from placeholder hints and only suggests {@code unlink}.
     */
    public static List<String> suggestMemberCommand(String rawCommandName, String[] args) {
        if (rawCommandName == null || rawCommandName.isBlank()) {
            return List.of();
        }
        String cmd = rawCommandName.trim().toLowerCase(Locale.ROOT);
        if (cmd.startsWith("/")) {
            cmd = cmd.substring(1);
        }
        String[] safeArgs = args == null ? new String[0] : args;
        String current = lastArg(safeArgs);

        if ("mappleauth".equals(cmd) || "mauth".equals(cmd)) {
            if (safeArgs.length <= 1) {
                return filterAndSort(MAUTH_SUBCOMMANDS, current);
            }
            String sub = safeArgs[0] == null ? "" : safeArgs[0].trim().toLowerCase(Locale.ROOT);
            if ("mappleauth".equals(sub) || "mauth".equals(sub)) {
                return List.of();
            }
            return suggestMemberCommand(sub, Arrays.copyOfRange(safeArgs, 1, safeArgs.length));
        }

        return switch (cmd) {
            case "login", "l" -> safeArgs.length <= 1
                    ? hintSuggestions(current, "<password>")
                    : List.of();
            case "register", "reg" -> switch (safeArgs.length) {
                case 0, 1 -> hintSuggestions(current, "<password>");
                case 2 -> hintSuggestions(current, "<confirmPassword>");
                default -> List.of();
            };
            case "changepassword", "changepw" -> switch (safeArgs.length) {
                case 0, 1 -> hintSuggestions(current, "<oldPassword>");
                case 2 -> hintSuggestions(current, "<newPassword>");
                default -> List.of();
            };
            case "resetpassword", "resetpw" -> switch (safeArgs.length) {
                case 0, 1 -> hintSuggestions(current, "<code>");
                case 2 -> hintSuggestions(current, "<newPassword>");
                case 3 -> hintSuggestions(current, "<repeatPassword>");
                default -> List.of();
            };
            case "sync" -> safeArgs.length <= 1
                    ? filterAndSort(List.of("unlink"), current)
                    : List.of();
            default -> List.of();
        };
    }

    /**
     * Shared admin command tab-completion logic across Paper, Velocity, and Bungee.
     */
    public static List<String> suggestAdminCommand(
            String[] args,
            Supplier<Collection<String>> onlinePlayersSupplier,
            Predicate<String> hasPermission
    ) {
        String[] safeArgs = args == null ? new String[0] : args;
        String current = lastArg(safeArgs);
        List<String> candidates = new ArrayList<>();

        if (safeArgs.length <= 1) {
            if (hasPermission.test(PermissionNodes.ADMIN_LOG_VIEW)) candidates.add("log");
            if (hasPermission.test(PermissionNodes.ADMIN_INFO)) {
                candidates.add("info");
                candidates.add("profile");
            }
            if (hasPermission.test(PermissionNodes.ADMIN_ALTS_SCAN)) candidates.add("alts");
            if (hasPermission.test(PermissionNodes.ADMIN_CHECKIP)) candidates.add("checkip");
            if (hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_ADD)
                    || hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_REMOVE)
                    || hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_LIST)) {
                candidates.add("exemptalt");
            }
            if (hasPermission.test(PermissionNodes.ADMIN_PASSWORD_SET)
                    || hasPermission.test(PermissionNodes.ADMIN_PASSWORD_CODE)) {
                candidates.add("password");
            }
            if (hasPermission.test(PermissionNodes.ADMIN_UNREGISTER)) candidates.add("unregister");
            if (hasPermission.test(PermissionNodes.ADMIN_LOCK)) candidates.add("lock");
            if (hasPermission.test(PermissionNodes.ADMIN_UNLOCK)) candidates.add("unlock");
            if (hasPermission.test(PermissionNodes.ADMIN_FORCELINK)) candidates.add("forcelink");
            if (hasPermission.test(PermissionNodes.ADMIN_UNLINK)) candidates.add("unlink");
            if (hasPermission.test(PermissionNodes.ADMIN_RELOAD)) candidates.add("reload");
            return filterAndSort(candidates, current);
        }

        String sub = safeArgs[0] == null ? "" : safeArgs[0].toLowerCase(Locale.ROOT);
        Collection<String> onlinePlayers = onlinePlayersSupplier != null ? onlinePlayersSupplier.get() : List.of();

        if (safeArgs.length == 2) {
            return switch (sub) {
                case "password" -> {
                    if (hasPermission.test(PermissionNodes.ADMIN_PASSWORD_SET)) candidates.add("set");
                    if (hasPermission.test(PermissionNodes.ADMIN_PASSWORD_CODE)) candidates.add("code");
                    yield filterAndSort(candidates, current);
                }
                case "exemptalt" -> {
                    if (hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_ADD)) candidates.add("add");
                    if (hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_REMOVE)) candidates.add("remove");
                    if (hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_LIST)) candidates.add("list");
                    yield filterAndSort(candidates, current);
                }
                case "log", "logs" -> {
                    if (!hasPermission.test(PermissionNodes.ADMIN_LOG_VIEW)) {
                        yield List.of();
                    }
                    candidates.add("all");
                    if (onlinePlayers != null) {
                        candidates.addAll(onlinePlayers);
                    }
                    yield filterWithHints(candidates, current, "<player|uuid>");
                }
                case "checkip" -> hasPermission.test(PermissionNodes.ADMIN_CHECKIP)
                        ? hintSuggestions(current, "<ipAddress>")
                        : List.of();
                case "info", "profile" -> hasPermission.test(PermissionNodes.ADMIN_INFO)
                        ? filterWithHints(onlinePlayers, current, "<player|uuid>")
                        : List.of();
                case "alts" -> hasPermission.test(PermissionNodes.ADMIN_ALTS_SCAN)
                        ? filterWithHints(onlinePlayers, current, "<player|uuid>")
                        : List.of();
                case "forcelink" -> hasPermission.test(PermissionNodes.ADMIN_FORCELINK)
                        ? filterWithHints(onlinePlayers, current, "<javaPlayer>")
                        : List.of();
                case "lock" -> hasPermission.test(PermissionNodes.ADMIN_LOCK)
                        ? filterWithHints(onlinePlayers, current, "<player>")
                        : List.of();
                case "unlock" -> hasPermission.test(PermissionNodes.ADMIN_UNLOCK)
                        ? filterWithHints(onlinePlayers, current, "<player>")
                        : List.of();
                case "unregister" -> hasPermission.test(PermissionNodes.ADMIN_UNREGISTER)
                        ? filterWithHints(onlinePlayers, current, "<player>")
                        : List.of();
                case "unlink" -> hasPermission.test(PermissionNodes.ADMIN_UNLINK)
                        ? filterWithHints(onlinePlayers, current, "<player>")
                        : List.of();
                default -> List.of();
            };
        }

        String arg1 = safeArgs[1] == null ? "" : safeArgs[1].toLowerCase(Locale.ROOT);
        if (safeArgs.length == 3) {
            if ("password".equals(sub)
                    && (("set".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_PASSWORD_SET))
                    || ("code".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_PASSWORD_CODE)))) {
                return filterWithHints(onlinePlayers, current, "<player>");
            }
            if ("exemptalt".equals(sub)
                    && (("add".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_ADD))
                    || ("remove".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_REMOVE)))) {
                return filterWithHints(onlinePlayers, current, "<player|ip>");
            }
            if ("forcelink".equals(sub) && hasPermission.test(PermissionNodes.ADMIN_FORCELINK)) {
                return hintSuggestions(current, "<bedrockXuid>");
            }
            if (("log".equals(sub) || "logs".equals(sub)) && hasPermission.test(PermissionNodes.ADMIN_LOG_VIEW)) {
                return filterAndSort(ActivityEventType.allNames(), current);
            }
            return List.of();
        }

        if (safeArgs.length == 4) {
            if ("password".equals(sub) && "set".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_PASSWORD_SET)) {
                return hintSuggestions(current, "<newPassword>");
            }
            if ("password".equals(sub) && "code".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_PASSWORD_CODE)) {
                return filterWithHints(DurationParser.RESET_EXPIRY_SUGGESTIONS, current, "<expiry>");
            }
            if ("forcelink".equals(sub) && hasPermission.test(PermissionNodes.ADMIN_FORCELINK)) {
                return hintSuggestions(current, "[gamertag]");
            }
            if ("exemptalt".equals(sub) && "add".equals(arg1) && hasPermission.test(PermissionNodes.ADMIN_EXEMPTALT_ADD)) {
                return hintSuggestions(current, "[reason]");
            }
        }

        if (safeArgs.length >= 4 && safeArgs.length <= 7
                && ("log".equals(sub) || "logs".equals(sub))
                && hasPermission.test(PermissionNodes.ADMIN_LOG_VIEW)) {
            Set<String> selected = new HashSet<>();
            for (int i = 2; i < safeArgs.length - 1; i++) {
                if (safeArgs[i] != null) {
                    selected.add(safeArgs[i].toUpperCase(Locale.ROOT));
                }
            }
            for (String ev : ActivityEventType.allNames()) {
                if (!selected.contains(ev)) {
                    candidates.add(ev);
                }
            }
            return filterAndSort(candidates, current);
        }

        return List.of();
    }

    public static String lastArg(String[] args) {
        if (args == null || args.length == 0) {
            return "";
        }
        String last = args[args.length - 1];
        return last != null ? last : "";
    }
}

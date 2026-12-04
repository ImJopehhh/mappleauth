package net.mappleproject.mappleauth.bungee;

import net.md_5.bungee.api.ChatColor;
import net.md_5.bungee.api.chat.BaseComponent;
import net.md_5.bungee.api.chat.TextComponent;

import java.awt.Color;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Converts MappleAuth MiniMessage strings into native BungeeCord {@link BaseComponent} arrays
 * with full 24-bit hex and gradient support, without requiring Kyori Adventure on BungeeCord.
 */
public final class BungeeMiniMessage {

    private static final Pattern TAG_PATTERN = Pattern.compile("<([^<>]+)>");

    private static final Map<String, ChatColor> NAMED_COLORS = Map.ofEntries(
            Map.entry("black", ChatColor.BLACK),
            Map.entry("dark_blue", ChatColor.DARK_BLUE),
            Map.entry("dark_green", ChatColor.DARK_GREEN),
            Map.entry("dark_aqua", ChatColor.DARK_AQUA),
            Map.entry("dark_red", ChatColor.DARK_RED),
            Map.entry("dark_purple", ChatColor.DARK_PURPLE),
            Map.entry("gold", ChatColor.GOLD),
            Map.entry("gray", ChatColor.GRAY),
            Map.entry("dark_gray", ChatColor.DARK_GRAY),
            Map.entry("blue", ChatColor.BLUE),
            Map.entry("green", ChatColor.GREEN),
            Map.entry("aqua", ChatColor.AQUA),
            Map.entry("red", ChatColor.RED),
            Map.entry("light_purple", ChatColor.LIGHT_PURPLE),
            Map.entry("yellow", ChatColor.YELLOW),
            Map.entry("white", ChatColor.WHITE)
    );

    private record StyleState(
            ChatColor color,
            boolean bold,
            boolean italic,
            boolean strikethrough,
            boolean underlined,
            Color gradStart,
            Color gradEnd
    ) {
        static final StyleState EMPTY = new StyleState(null, false, false, false, false, null, null);

        StyleState withColor(ChatColor c) {
            return new StyleState(c, bold, italic, strikethrough, underlined, null, null);
        }

        StyleState withBold(boolean b) {
            return new StyleState(color, b, italic, strikethrough, underlined, gradStart, gradEnd);
        }

        StyleState withItalic(boolean i) {
            return new StyleState(color, bold, i, strikethrough, underlined, gradStart, gradEnd);
        }

        StyleState withStrikethrough(boolean s) {
            return new StyleState(color, bold, italic, s, underlined, gradStart, gradEnd);
        }

        StyleState withUnderlined(boolean u) {
            return new StyleState(color, bold, italic, strikethrough, u, gradStart, gradEnd);
        }

        StyleState withGradient(Color start, Color end) {
            return new StyleState(null, bold, italic, strikethrough, underlined, start, end);
        }
    }

    private BungeeMiniMessage() {
    }

    public static BaseComponent[] toComponents(String miniMessage) {
        if (miniMessage == null || miniMessage.isEmpty()) {
            return new BaseComponent[]{new TextComponent("")};
        }

        List<BaseComponent> out = new ArrayList<>();
        Deque<StyleState> stack = new ArrayDeque<>();
        stack.push(StyleState.EMPTY);

        Matcher matcher = TAG_PATTERN.matcher(miniMessage);
        int cursor = 0;
        while (matcher.find()) {
            String rawTag = matcher.group(1);
            if ("newline".equalsIgnoreCase(rawTag) || "br".equalsIgnoreCase(rawTag)) {
                appendStyledText(out, miniMessage.substring(cursor, matcher.start()), stack.peek());
                appendStyledText(out, "\n", StyleState.EMPTY);
                cursor = matcher.end();
                continue;
            }

            StyleState current = stack.peek();
            StyleState next = applyTag(rawTag.trim(), stack);
            if (next != null) {
                appendStyledText(out, miniMessage.substring(cursor, matcher.start()), current);
                cursor = matcher.end();
            }
        }
        appendStyledText(out, miniMessage.substring(cursor), stack.peek());

        if (out.isEmpty()) {
            return new BaseComponent[]{new TextComponent("")};
        }
        return out.toArray(BaseComponent[]::new);
    }

    public static BaseComponent toSingleComponent(String miniMessage) {
        BaseComponent[] parts = toComponents(miniMessage);
        TextComponent root = new TextComponent();
        for (BaseComponent part : parts) {
            root.addExtra(part);
        }
        return root;
    }

    private static StyleState applyTag(String tag, Deque<StyleState> stack) {
        String lower = tag.toLowerCase(Locale.ROOT);
        StyleState current = stack.peek();

        if ("reset".equals(lower) || "/".equals(lower)) {
            stack.clear();
            stack.push(StyleState.EMPTY);
            return StyleState.EMPTY;
        }

        if (lower.startsWith("/")) {
            String closeName = lower.substring(1);
            if (isKnownCloseTag(closeName)) {
                if (stack.size() > 1) {
                    stack.pop();
                }
                return stack.peek();
            }
            return null;
        }

        if ("bold".equals(lower) || "b".equals(lower)) {
            StyleState next = current.withBold(true);
            stack.push(next);
            return next;
        }
        if ("italic".equals(lower) || "i".equals(lower)) {
            StyleState next = current.withItalic(true);
            stack.push(next);
            return next;
        }
        if ("st".equals(lower) || "strikethrough".equals(lower)) {
            StyleState next = current.withStrikethrough(true);
            stack.push(next);
            return next;
        }
        if ("u".equals(lower) || "underlined".equals(lower)) {
            StyleState next = current.withUnderlined(true);
            stack.push(next);
            return next;
        }

        if (NAMED_COLORS.containsKey(lower)) {
            StyleState next = current.withColor(NAMED_COLORS.get(lower));
            stack.push(next);
            return next;
        }

        if (lower.startsWith("#") && lower.length() == 7 && isHex(lower.substring(1))) {
            StyleState next = current.withColor(ChatColor.of(lower));
            stack.push(next);
            return next;
        }

        if (lower.startsWith("color:") || lower.startsWith("c:")) {
            String val = lower.substring(lower.indexOf(':') + 1).trim();
            ChatColor resolved = parseColor(val);
            if (resolved != null) {
                StyleState next = current.withColor(resolved);
                stack.push(next);
                return next;
            }
            return null;
        }

        if (lower.startsWith("gradient:")) {
            String[] parts = lower.substring("gradient:".length()).split(":");
            if (parts.length >= 2) {
                Color start = parseAwtColor(parts[0].trim());
                Color end = parseAwtColor(parts[parts.length - 1].trim());
                if (start != null && end != null) {
                    StyleState next = current.withGradient(start, end);
                    stack.push(next);
                    return next;
                }
            }
            return null;
        }

        return null;
    }

    private static boolean isKnownCloseTag(String closeName) {
        return NAMED_COLORS.containsKey(closeName)
                || "bold".equals(closeName) || "b".equals(closeName)
                || "italic".equals(closeName) || "i".equals(closeName)
                || "st".equals(closeName) || "strikethrough".equals(closeName)
                || "u".equals(closeName) || "underlined".equals(closeName)
                || "color".equals(closeName) || "c".equals(closeName)
                || "gradient".equals(closeName)
                || (closeName.startsWith("#") && closeName.length() == 7 && isHex(closeName.substring(1)));
    }

    private static ChatColor parseColor(String token) {
        if (NAMED_COLORS.containsKey(token)) {
            return NAMED_COLORS.get(token);
        }
        if (token.startsWith("#") && token.length() == 7 && isHex(token.substring(1))) {
            return ChatColor.of(token);
        }
        return null;
    }

    private static Color parseAwtColor(String token) {
        if (token.startsWith("#") && token.length() == 7 && isHex(token.substring(1))) {
            return Color.decode(token);
        }
        return null;
    }

    private static boolean isHex(String hex) {
        for (int i = 0; i < hex.length(); i++) {
            char ch = hex.charAt(i);
            boolean ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static void appendStyledText(List<BaseComponent> out, String text, StyleState style) {
        if (text == null || text.isEmpty()) {
            return;
        }
        if (style.gradStart() != null && style.gradEnd() != null && text.length() > 1) {
            int len = text.length();
            for (int i = 0; i < len; i++) {
                float ratio = (float) i / (float) (len - 1);
                int r = Math.round(style.gradStart().getRed() + ratio * (style.gradEnd().getRed() - style.gradStart().getRed()));
                int g = Math.round(style.gradStart().getGreen() + ratio * (style.gradEnd().getGreen() - style.gradStart().getGreen()));
                int b = Math.round(style.gradStart().getBlue() + ratio * (style.gradEnd().getBlue() - style.gradStart().getBlue()));
                TextComponent comp = new TextComponent(String.valueOf(text.charAt(i)));
                comp.setColor(ChatColor.of(new Color(r, g, b)));
                applyDecorations(comp, style);
                out.add(comp);
            }
            return;
        }

        TextComponent comp = new TextComponent(text);
        if (style.color() != null) {
            comp.setColor(style.color());
        } else if (style.gradStart() != null) {
            comp.setColor(ChatColor.of(style.gradStart()));
        }
        applyDecorations(comp, style);
        out.add(comp);
    }

    private static void applyDecorations(TextComponent comp, StyleState style) {
        if (style.bold()) {
            comp.setBold(true);
        }
        if (style.italic()) {
            comp.setItalic(true);
        }
        if (style.strikethrough()) {
            comp.setStrikethrough(true);
        }
        if (style.underlined()) {
            comp.setUnderlined(true);
        }
    }
}

package net.mappleproject.mappleauth.util;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses and formats flexible password reset expiry durations (supports seconds, minutes, hours,
 * and compound expressions like {@code 2h30m} or {@code 2h 30m}, capped at 6 hours).
 */
public final class DurationParser {

    public static final long DEFAULT_RESET_EXPIRY_SECONDS = 30L * 60L;
    public static final long MIN_RESET_EXPIRY_SECONDS = 10L;
    public static final long MAX_RESET_EXPIRY_SECONDS = 6L * 3600L;

    public static final List<String> RESET_EXPIRY_SUGGESTIONS = List.of(
            "30s", "10m", "15m", "30m", "40m", "1h", "3h", "6h"
    );

    private static final Pattern SEGMENT_PATTERN = Pattern.compile("(\\d+)\\s*([hms])");

    private DurationParser() {
    }

    /**
     * Parses a reset expiry expression into seconds. Empty/null returns {@link #DEFAULT_RESET_EXPIRY_SECONDS}.
     * Rejects negative, malformed, duplicate-unit, &lt; 10s, or &gt; 6h durations.
     */
    public static long parseResetExpirySeconds(String rawInput) {
        if (rawInput == null || rawInput.isBlank()) {
            return DEFAULT_RESET_EXPIRY_SECONDS;
        }
        String compact = rawInput.trim().toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        if (compact.isEmpty()) {
            return DEFAULT_RESET_EXPIRY_SECONDS;
        }

        Matcher matcher = SEGMENT_PATTERN.matcher(compact);
        int expectedStart = 0;
        long totalSeconds = 0L;
        boolean seenH = false;
        boolean seenM = false;
        boolean seenS = false;

        while (matcher.find()) {
            if (matcher.start() != expectedStart) {
                throw new IllegalArgumentException(
                        "Invalid expiry format '" + rawInput + "'. Examples: 30s, 16m, 2h30m, 6h (max 6h).");
            }
            expectedStart = matcher.end();

            long amount;
            try {
                amount = Long.parseLong(matcher.group(1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Duration value is too large: " + rawInput);
            }
            if (amount <= 0L) {
                throw new IllegalArgumentException("Duration segments must be greater than zero: " + rawInput);
            }

            String unit = matcher.group(2);
            switch (unit) {
                case "h" -> {
                    if (seenH) {
                        throw new IllegalArgumentException("Duplicate 'h' unit in duration: " + rawInput);
                    }
                    seenH = true;
                    totalSeconds = safeAdd(totalSeconds, safeMultiply(amount, 3600L));
                }
                case "m" -> {
                    if (seenM) {
                        throw new IllegalArgumentException("Duplicate 'm' unit in duration: " + rawInput);
                    }
                    seenM = true;
                    totalSeconds = safeAdd(totalSeconds, safeMultiply(amount, 60L));
                }
                case "s" -> {
                    if (seenS) {
                        throw new IllegalArgumentException("Duplicate 's' unit in duration: " + rawInput);
                    }
                    seenS = true;
                    totalSeconds = safeAdd(totalSeconds, amount);
                }
                default -> throw new IllegalArgumentException("Unsupported duration unit: " + unit);
            }
        }

        if (expectedStart != compact.length() || totalSeconds == 0L) {
            throw new IllegalArgumentException(
                    "Invalid expiry format '" + rawInput + "'. Examples: 30s, 16m, 2h30m, 6h (max 6h).");
        }
        if (totalSeconds < MIN_RESET_EXPIRY_SECONDS) {
            throw new IllegalArgumentException(
                    "Minimum reset code expiry is " + MIN_RESET_EXPIRY_SECONDS + " seconds.");
        }
        if (totalSeconds > MAX_RESET_EXPIRY_SECONDS) {
            throw new IllegalArgumentException(
                    "Maximum reset code expiry is 6 hours (6h).");
        }
        return totalSeconds;
    }

    public static String formatDuration(long totalSeconds) {
        if (totalSeconds <= 0L) {
            return "0 seconds";
        }
        long hours = totalSeconds / 3600L;
        long minutes = (totalSeconds % 3600L) / 60L;
        long seconds = totalSeconds % 60L;

        List<String> parts = new ArrayList<>(3);
        if (hours > 0L) {
            parts.add(hours + (hours == 1L ? " hour" : " hours"));
        }
        if (minutes > 0L) {
            parts.add(minutes + (minutes == 1L ? " minute" : " minutes"));
        }
        if (seconds > 0L) {
            parts.add(seconds + (seconds == 1L ? " second" : " seconds"));
        }
        return String.join(" ", parts);
    }

    private static long safeMultiply(long a, long b) {
        try {
            return Math.multiplyExact(a, b);
        } catch (ArithmeticException e) {
            return MAX_RESET_EXPIRY_SECONDS + 1L;
        }
    }

    private static long safeAdd(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException e) {
            return MAX_RESET_EXPIRY_SECONDS + 1L;
        }
    }
}

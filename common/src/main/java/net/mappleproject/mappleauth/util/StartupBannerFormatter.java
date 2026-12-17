package net.mappleproject.mappleauth.util;

import net.mappleproject.mappleauth.service.UpdateCheckerService.UpdateCheckResult;
import net.mappleproject.mappleauth.service.UpdateCheckerService.UpdateStatus;

import java.util.List;
import java.util.logging.Logger;

/**
 * Formats standout ANSI startup banners and security diagnostic callouts for server/proxy consoles.
 */
public final class StartupBannerFormatter {

    private static final String RESET = "\u001B[0m";
    private static final String BOLD = "\u001B[1m";
    private static final String GOLD = "\u001B[38;5;214m";
    private static final String CORAL = "\u001B[38;5;209m";
    private static final String CYAN = "\u001B[38;5;81m";
    private static final String GREEN = "\u001B[38;5;82m";
    private static final String YELLOW = "\u001B[38;5;221m";
    private static final String RED = "\u001B[38;5;203m";
    private static final String GRAY = "\u001B[38;5;245m";

    private StartupBannerFormatter() {
    }

    public static void logStartupBanner(
            Logger logger,
            String version,
            String platformLine,
            String modeBadge,
            List<String> details,
            boolean ok
    ) {
        if (logger == null) {
            return;
        }
        String statusColor = ok ? GREEN : RED;
        String statusLabel = ok ? "ACTIVE" : "LOCKDOWN";
        logger.info(GRAY + "============================================================" + RESET);
        logger.info("  " + GOLD + BOLD + "MAPPLE" + CORAL + BOLD + "AUTH" + RESET
                + GRAY + " v" + version + RESET
                + "  " + CYAN + "[" + modeBadge + "]" + RESET
                + "  " + statusColor + BOLD + statusLabel + RESET);
        if (platformLine != null && !platformLine.isBlank()) {
            logger.info("  " + GRAY + "Runtime: " + RESET + platformLine);
        }
        if (details != null) {
            for (String detail : details) {
                if (detail != null && !detail.isBlank()) {
                    logger.info("  " + GRAY + "- " + RESET + detail);
                }
            }
        }
        logger.info(GRAY + "============================================================" + RESET);
    }

    public static void logVelocitySecretWarning(Logger logger) {
        if (logger == null) {
            return;
        }
        logger.warning(RED + BOLD + "============================================================" + RESET);
        logger.warning(RED + BOLD + "  [DIAGNOSTIC] VELOCITY FORWARDING SECRET MISSING!" + RESET);
        logger.warning(YELLOW + "  proxies.velocity.enabled is true in config/paper-global.yml," + RESET);
        logger.warning(YELLOW + "  but proxies.velocity.secret is empty!" + RESET);
        logger.warning(GRAY + "  Players connecting via Velocity will fail verification until" + RESET);
        logger.warning(GRAY + "  you paste forwarding.secret into config/paper-global.yml." + RESET);
        logger.warning(RED + BOLD + "============================================================" + RESET);
    }

    public static void logUpdateCheckStarted(Logger logger, String currentVersion) {
        if (logger == null) {
            return;
        }
        logger.info(CYAN + "[UpdateChecker] " + RESET
                + "Checking for MappleAuth updates (current: " + GOLD + "v" + currentVersion + RESET + ")...");
    }

    public static void logUpdateCheckResult(Logger logger, UpdateCheckResult result) {
        if (logger == null || result == null) {
            return;
        }
        if (result.status() == UpdateStatus.UPDATE_AVAILABLE) {
            logger.warning(YELLOW + BOLD + "============================================================" + RESET);
            logger.warning("  " + GOLD + BOLD + "MAPPLE" + CORAL + BOLD + "AUTH" + RESET
                    + "  " + YELLOW + BOLD + "NEW UPDATE AVAILABLE!" + RESET);
            logger.warning("  " + GRAY + "Installed : " + RESET + YELLOW + "v" + result.currentVersion() + RESET);
            logger.warning("  " + GRAY + "Latest    : " + RESET + GREEN + BOLD + "v" + result.latestVersion() + RESET);
            logger.warning("  " + GRAY + "Download  : " + RESET + CYAN + result.releaseUrl() + RESET);
            logger.warning(YELLOW + BOLD + "============================================================" + RESET);
            return;
        }
        if (result.status() == UpdateStatus.UP_TO_DATE) {
            logger.info(GREEN + "[UpdateChecker] " + RESET
                    + "You are running the latest version (" + GREEN + "v" + result.currentVersion() + RESET + ").");
            return;
        }
        String reason = (result.errorMessage() == null || result.errorMessage().isBlank())
                ? "Unknown error"
                : result.errorMessage();
        logger.warning(YELLOW + "[UpdateChecker] Could not check for updates: " + reason + RESET);
    }
}

package net.mappleproject.mappleauth.service;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.StartupBannerFormatter;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Dependency-free asynchronous GitHub Releases update checker using Java 21 {@link HttpClient}
 * and Paper/Proxy-provided Gson, with post-startup log coordination and per-UUID notification cooldown.
 */
public class UpdateCheckerService {

    public static final String DEFAULT_GITHUB_REPO = "ImJopehhh/mappleauth";
    public static final long DEFAULT_CHECK_INTERVAL_MILLIS = 6L * 60L * 60L * 1000L;
    public static final long DEFAULT_NOTIFY_COOLDOWN_MILLIS = 60L * 60L * 1000L;
    private static final int MAX_COOLDOWN_ENTRIES = 4096;

    private static final HttpClient SHARED_HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(4))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();

    public enum UpdateStatus {
        UP_TO_DATE,
        UPDATE_AVAILABLE,
        FAILED
    }

    public record HttpFetchResponse(int statusCode, String body, String error) {
    }

    public record UpdateCheckResult(
            UpdateStatus status,
            String currentVersion,
            String latestVersion,
            String releaseUrl,
            String errorMessage
    ) {
        public boolean isUpdateAvailable() {
            return status == UpdateStatus.UPDATE_AVAILABLE;
        }
    }

    private final String currentVersion;
    private final String nodeLabel;
    private final String githubRepoSlug;
    private final Function<String, HttpFetchResponse> httpFetcher;
    private final LongSupplier clockMillis;
    private final long checkIntervalMillis;
    private final long notifyCooldownMillis;

    private final Object stateLock = new Object();
    private volatile UpdateCheckResult cachedResult;
    private volatile long lastCheckedAtMillis = Long.MIN_VALUE;
    private volatile boolean checkInFlight = false;
    private boolean startupCompleted = false;
    private boolean postStartupLogged = false;

    private final Map<UUID, Long> lastNotifiedByUuid = new ConcurrentHashMap<>();
    private volatile CancellableTask refreshTimerTask;

    public UpdateCheckerService(String currentVersion, String nodeLabel) {
        this(
                currentVersion,
                nodeLabel,
                DEFAULT_GITHUB_REPO,
                createDefaultHttpFetcher(currentVersion),
                System::currentTimeMillis,
                DEFAULT_CHECK_INTERVAL_MILLIS,
                DEFAULT_NOTIFY_COOLDOWN_MILLIS
        );
    }

    public UpdateCheckerService(String currentVersion, String nodeLabel, long checkIntervalMillis) {
        this(
                currentVersion,
                nodeLabel,
                DEFAULT_GITHUB_REPO,
                createDefaultHttpFetcher(currentVersion),
                System::currentTimeMillis,
                checkIntervalMillis,
                DEFAULT_NOTIFY_COOLDOWN_MILLIS
        );
    }

    public UpdateCheckerService(
            String currentVersion,
            String nodeLabel,
            String githubRepoSlug,
            Function<String, HttpFetchResponse> httpFetcher,
            LongSupplier clockMillis,
            long checkIntervalMillis,
            long notifyCooldownMillis
    ) {
        this.currentVersion = normalizeDisplayVersion(currentVersion);
        this.nodeLabel = (nodeLabel == null || nodeLabel.isBlank()) ? "Server" : nodeLabel.trim();
        this.githubRepoSlug = (githubRepoSlug == null || githubRepoSlug.isBlank()) ? DEFAULT_GITHUB_REPO : githubRepoSlug.trim();
        this.httpFetcher = Objects.requireNonNull(httpFetcher);
        this.clockMillis = Objects.requireNonNull(clockMillis);
        this.checkIntervalMillis = Math.max(60_000L, checkIntervalMillis);
        this.notifyCooldownMillis = Math.max(0L, notifyCooldownMillis);
    }

    public String getCurrentVersion() {
        return currentVersion;
    }

    public String getNodeLabel() {
        return nodeLabel;
    }

    public static long resolveCheckIntervalMillis(PluginConfig config) {
        if (config == null) {
            return DEFAULT_CHECK_INTERVAL_MILLIS;
        }
        int hours = config.getInt("settings.update-checker.check-interval-hours", 6);
        return Math.max(1L, hours) * 60L * 60L * 1000L;
    }

    public static boolean isEnabled(PluginConfig config) {
        return config == null || config.getBoolean("settings.update-checker.enabled", true);
    }

    public static boolean isNotifyAdminsEnabled(PluginConfig config) {
        return config == null || config.getBoolean("settings.update-checker.notify-admins", true);
    }

    /**
     * Starts an asynchronous update check. Logs once startup is also marked completed
     * via {@link #markStartupCompleted(Consumer)}.
     */
    public void startAsyncCheck(Executor executor, Consumer<UpdateCheckResult> postStartupLogger) {
        dispatchCheck(executor, postStartupLogger, true);
    }

    /**
     * Refreshes the cached release status asynchronously if the configured check interval has elapsed.
     */
    public void refreshIfStale(Executor executor, Consumer<UpdateCheckResult> onNewUpdateAvailable) {
        long now = clockMillis.getAsLong();
        if (lastCheckedAtMillis != Long.MIN_VALUE && (now - lastCheckedAtMillis) < checkIntervalMillis) {
            return;
        }
        dispatchCheck(executor, result -> {
            if (result != null && result.isUpdateAvailable() && onNewUpdateAvailable != null) {
                onNewUpdateAvailable.accept(result);
            }
        }, false);
    }

    private void dispatchCheck(Executor executor, Consumer<UpdateCheckResult> resultCallback, boolean initialStartupCheck) {
        synchronized (stateLock) {
            if (checkInFlight) {
                return;
            }
            checkInFlight = true;
        }

        Executor targetExecutor = executor != null ? executor : Runnable::run;
        targetExecutor.execute(() -> {
            UpdateCheckResult result;
            try {
                String apiUrl = "https://api.github.com/repos/" + githubRepoSlug + "/releases/latest";
                HttpFetchResponse response = httpFetcher.apply(apiUrl);
                if (response == null) {
                    result = failed("No response from update endpoint");
                } else if (response.error() != null && !response.error().isBlank()) {
                    result = failed(response.error());
                } else if (response.statusCode() == 404) {
                    result = failed("No GitHub release published yet (HTTP 404)");
                } else if (response.statusCode() < 200 || response.statusCode() >= 300) {
                    result = failed("HTTP " + response.statusCode() + " from GitHub API");
                } else {
                    result = parseGitHubReleaseJson(currentVersion, response.body(), githubRepoSlug);
                }
            } catch (Throwable t) {
                String msg = t.getMessage();
                result = failed((msg == null || msg.isBlank()) ? t.getClass().getSimpleName() : msg);
            }

            UpdateCheckResult toLogAfterStartup = null;
            synchronized (stateLock) {
                this.cachedResult = result;
                this.lastCheckedAtMillis = clockMillis.getAsLong();
                this.checkInFlight = false;
                if (initialStartupCheck && startupCompleted && !postStartupLogged) {
                    postStartupLogged = true;
                    toLogAfterStartup = result;
                }
            }

            if (initialStartupCheck) {
                if (toLogAfterStartup != null && resultCallback != null) {
                    resultCallback.accept(toLogAfterStartup);
                }
            } else if (resultCallback != null) {
                resultCallback.accept(result);
            }
        });
    }

    /**
     * Signals that server/proxy startup is finished. If the initial update check already completed,
     * invokes {@code postStartupLogger} immediately once.
     */
    public void markStartupCompleted(Consumer<UpdateCheckResult> postStartupLogger) {
        UpdateCheckResult readyToLog = null;
        synchronized (stateLock) {
            this.startupCompleted = true;
            if (cachedResult != null && !postStartupLogged) {
                postStartupLogged = true;
                readyToLog = cachedResult;
            }
        }
        if (readyToLog != null && postStartupLogger != null) {
            postStartupLogger.accept(readyToLog);
        }
    }

    public Optional<UpdateCheckResult> getAvailableUpdate() {
        UpdateCheckResult result = cachedResult;
        if (result != null && result.isUpdateAvailable()) {
            return Optional.of(result);
        }
        return Optional.empty();
    }

    public Optional<UpdateCheckResult> getCachedResult() {
        return Optional.ofNullable(cachedResult);
    }

    public boolean tryAcquireNotifyCooldown(UUID playerUuid) {
        if (playerUuid == null) {
            return false;
        }
        long now = clockMillis.getAsLong();
        Long last = lastNotifiedByUuid.get(playerUuid);
        if (last != null && (now - last) < notifyCooldownMillis) {
            return false;
        }
        if (lastNotifiedByUuid.size() >= MAX_COOLDOWN_ENTRIES) {
            lastNotifiedByUuid.entrySet().removeIf(e -> (now - e.getValue()) >= notifyCooldownMillis);
            if (lastNotifiedByUuid.size() >= MAX_COOLDOWN_ENTRIES) {
                lastNotifiedByUuid.clear();
            }
        }
        lastNotifiedByUuid.put(playerUuid, now);
        return true;
    }

    public static UpdateCheckResult parseGitHubReleaseJson(String currentVersion, String jsonBody, String repoSlug) {
        String safeSlug = (repoSlug == null || repoSlug.isBlank()) ? DEFAULT_GITHUB_REPO : repoSlug.trim();
        String fallbackUrl = "https://github.com/" + safeSlug + "/releases/latest";
        if (jsonBody == null || jsonBody.isBlank()) {
            return new UpdateCheckResult(UpdateStatus.FAILED, normalizeDisplayVersion(currentVersion), "", fallbackUrl, "Empty JSON response");
        }
        try {
            JsonElement rootEl = JsonParser.parseString(jsonBody);
            if (!rootEl.isJsonObject()) {
                return new UpdateCheckResult(UpdateStatus.FAILED, normalizeDisplayVersion(currentVersion), "", fallbackUrl, "Invalid JSON payload");
            }
            JsonObject obj = rootEl.getAsJsonObject();
            String tagName = obj.has("tag_name") && !obj.get("tag_name").isJsonNull()
                    ? obj.get("tag_name").getAsString()
                    : "";
            String normalizedLatest = normalizeDisplayVersion(tagName);
            if (normalizedLatest.isBlank()) {
                return new UpdateCheckResult(UpdateStatus.FAILED, normalizeDisplayVersion(currentVersion), "", fallbackUrl, "Missing tag_name in release payload");
            }

            String rawUrl = obj.has("html_url") && !obj.get("html_url").isJsonNull()
                    ? obj.get("html_url").getAsString()
                    : "";
            String safeUrl = sanitizeReleaseUrl(rawUrl, safeSlug, fallbackUrl);
            String normalizedCurrent = normalizeDisplayVersion(currentVersion);
            UpdateStatus status = compareVersions(normalizedCurrent, normalizedLatest) < 0
                    ? UpdateStatus.UPDATE_AVAILABLE
                    : UpdateStatus.UP_TO_DATE;
            return new UpdateCheckResult(status, normalizedCurrent, normalizedLatest, safeUrl, null);
        } catch (Exception e) {
            return new UpdateCheckResult(UpdateStatus.FAILED, normalizeDisplayVersion(currentVersion), "", fallbackUrl, e.getMessage());
        }
    }

    /**
     * Compares two semantic version strings (ignoring leading {@code v} and supporting pre-release suffixes).
     * Returns {@code < 0} when {@code current < remote}, {@code 0} when equal, {@code > 0} when {@code current > remote}.
     */
    public static int compareVersions(String current, String remote) {
        ParsedVersion a = parseVersion(current);
        ParsedVersion b = parseVersion(remote);
        int maxLen = Math.max(a.numbers.length, b.numbers.length);
        for (int i = 0; i < maxLen; i++) {
            int va = i < a.numbers.length ? a.numbers[i] : 0;
            int vb = i < b.numbers.length ? b.numbers[i] : 0;
            if (va != vb) {
                return Integer.compare(va, vb);
            }
        }
        boolean aPre = !a.preRelease.isEmpty();
        boolean bPre = !b.preRelease.isEmpty();
        if (aPre && !bPre) {
            return -1;
        }
        if (!aPre && bPre) {
            return 1;
        }
        return a.preRelease.compareToIgnoreCase(b.preRelease);
    }

    public static List<String> buildAdminNotificationLines(UpdateCheckResult result, String nodeLabel, boolean bedrock) {
        if (result == null || !result.isUpdateAvailable()) {
            return List.of();
        }
        String safeNode = ChatUI.escapeMiniMessage((nodeLabel == null || nodeLabel.isBlank()) ? "Server" : nodeLabel);
        String safeCurrent = ChatUI.escapeMiniMessage(normalizeDisplayVersion(result.currentVersion()));
        String safeLatest = ChatUI.escapeMiniMessage(normalizeDisplayVersion(result.latestVersion()));
        String safeUrl = result.releaseUrl();

        List<String> lines = new ArrayList<>();
        lines.add("");
        lines.add(ChatUI.DIVIDER);
        lines.add(ChatUI.formatHeaderTitle("MAPPLEAUTH", "UPDATE AVAILABLE", bedrock));
        lines.add(ChatUI.DIVIDER);
        lines.add(ChatUI.formatItem("Server Node", "<white>" + safeNode + "</white>", bedrock));
        lines.add(ChatUI.formatItem("Installed", "<yellow>v" + safeCurrent + "</yellow>", bedrock));
        lines.add(ChatUI.formatItem("Latest", "<green>v" + safeLatest + "</green>", bedrock));
        String downloadValue = bedrock
                ? "<aqua>" + safeUrl + "</aqua>"
                : "<aqua><click:open_url:'" + safeUrl + "'><hover:show_text:'<gray>Click to open GitHub release</gray>'><u>" + safeUrl + "</u></hover></click></aqua>";
        lines.add(ChatUI.formatItem("Download", downloadValue, bedrock));
        lines.add(ChatUI.DIVIDER);
        lines.add("");
        return List.copyOf(lines);
    }

    public static void sendPlatformAdminNotification(PlatformPlayer player, UpdateCheckResult result, String nodeLabel) {
        if (player == null || !player.isOnline() || result == null || !result.isUpdateAvailable()) {
            return;
        }
        boolean bedrock = ChatUI.isBedrockSender(player);
        for (String line : buildAdminNotificationLines(result, nodeLabel, bedrock)) {
            player.sendMiniMessage(line);
        }
    }

    public static Executor resolveAsyncExecutor(PlatformAdapter adapter) {
        return PluginExecutors.safeDbExecutor(adapter);
    }

    /**
     * Logs startup check message, runs initial async check, and schedules periodic refreshes.
     */
    public void startWithAdapter(PlatformAdapter adapter) {
        if (adapter == null || !isEnabled(adapter.getConfig())) {
            return;
        }
        StartupBannerFormatter.logUpdateCheckStarted(adapter.getLogger(), currentVersion);
        Executor exec = resolveAsyncExecutor(adapter);
        startAsyncCheck(exec, res -> StartupBannerFormatter.logUpdateCheckResult(adapter.getLogger(), res));

        long intervalSeconds = Math.max(3600L, checkIntervalMillis / 1000L);
        this.refreshTimerTask = adapter.runAsyncTimer(
                () -> refreshIfStale(exec, res -> StartupBannerFormatter.logUpdateCheckResult(adapter.getLogger(), res)),
                intervalSeconds,
                intervalSeconds
        );
    }

    public void shutdown() {
        CancellableTask task = this.refreshTimerTask;
        this.refreshTimerTask = null;
        if (task != null) {
            try {
                task.cancel();
            } catch (Throwable ignored) {
            }
        }
    }

    private UpdateCheckResult failed(String error) {
        String fallbackUrl = "https://github.com/" + githubRepoSlug + "/releases/latest";
        return new UpdateCheckResult(UpdateStatus.FAILED, currentVersion, "", fallbackUrl, error);
    }

    private static String sanitizeReleaseUrl(String rawUrl, String repoSlug, String fallbackUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return fallbackUrl;
        }
        String trimmed = rawUrl.trim();
        String expectedPrefix = "https://github.com/" + repoSlug + "/";
        if (!trimmed.toLowerCase(Locale.ROOT).startsWith(expectedPrefix.toLowerCase(Locale.ROOT))) {
            return fallbackUrl;
        }
        if (trimmed.indexOf('<') >= 0 || trimmed.indexOf('>') >= 0 || trimmed.indexOf('\'') >= 0 || trimmed.indexOf('"') >= 0) {
            return fallbackUrl;
        }
        return trimmed;
    }

    private static String normalizeDisplayVersion(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 1 && (trimmed.charAt(0) == 'v' || trimmed.charAt(0) == 'V') && Character.isDigit(trimmed.charAt(1))) {
            trimmed = trimmed.substring(1);
        }
        return trimmed;
    }

    private record ParsedVersion(int[] numbers, String preRelease) {
    }

    private static ParsedVersion parseVersion(String raw) {
        String clean = normalizeDisplayVersion(raw);
        if (clean.isEmpty()) {
            return new ParsedVersion(new int[]{0}, "");
        }
        int plusIdx = clean.indexOf('+');
        if (plusIdx >= 0) {
            clean = clean.substring(0, plusIdx);
        }
        int dashIdx = clean.indexOf('-');
        String core = dashIdx >= 0 ? clean.substring(0, dashIdx) : clean;
        String pre = dashIdx >= 0 ? clean.substring(dashIdx + 1) : "";

        String[] parts = core.split("\\.");
        int[] nums = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String digits = parts[i].replaceAll("[^0-9]", "");
            if (!digits.isEmpty()) {
                try {
                    nums[i] = Integer.parseInt(digits);
                } catch (NumberFormatException ignored) {
                    nums[i] = 0;
                }
            }
        }
        return new ParsedVersion(nums, pre);
    }

    private static Function<String, HttpFetchResponse> createDefaultHttpFetcher(String currentVersion) {
        String ua = "MappleAuth/" + normalizeDisplayVersion(currentVersion);
        return url -> {
            try {
                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(Duration.ofSeconds(5))
                        .header("Accept", "application/vnd.github+json")
                        .header("User-Agent", ua)
                        .GET()
                        .build();
                HttpResponse<String> response = SHARED_HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
                return new HttpFetchResponse(response.statusCode(), response.body(), null);
            } catch (Exception e) {
                return new HttpFetchResponse(0, null, e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
            }
        };
    }
}

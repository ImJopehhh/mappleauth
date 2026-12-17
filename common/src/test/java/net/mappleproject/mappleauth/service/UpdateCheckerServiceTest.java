package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.service.UpdateCheckerService.UpdateCheckResult;
import net.mappleproject.mappleauth.service.UpdateCheckerService.UpdateStatus;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class UpdateCheckerServiceTest {

    @Test
    void comparesSemanticVersionsAndPreReleasesAccurately() {
        assertTrue(UpdateCheckerService.compareVersions("1.3.0", "1.3.1") < 0);
        assertTrue(UpdateCheckerService.compareVersions("1.3.0", "v1.10.0") < 0);
        assertEquals(0, UpdateCheckerService.compareVersions("v1.3.0", "1.3.0"));
        assertTrue(UpdateCheckerService.compareVersions("1.3.0-SNAPSHOT", "1.3.0") < 0);
        assertTrue(UpdateCheckerService.compareVersions("1.4.0", "1.3.9") > 0);
        assertTrue(UpdateCheckerService.compareVersions("1.3.0-rc1", "1.3.0-rc2") < 0);
    }

    @Test
    void parsesGitHubReleaseJsonAndValidatesUntrustedUrls() {
        String validJson = """
                {
                  "tag_name": "v1.3.1",
                  "html_url": "https://github.com/ImJopehhh/mappleauth/releases/tag/v1.3.1"
                }
                """;
        UpdateCheckResult available = UpdateCheckerService.parseGitHubReleaseJson(
                "1.3.0", validJson, "ImJopehhh/mappleauth");
        assertEquals(UpdateStatus.UPDATE_AVAILABLE, available.status());
        assertEquals("1.3.1", available.latestVersion());
        assertEquals("https://github.com/ImJopehhh/mappleauth/releases/tag/v1.3.1", available.releaseUrl());

        String spoofedUrlJson = """
                {
                  "tag_name": "v1.3.1<red>hack",
                  "html_url": "https://evil.example/phish"
                }
                """;
        UpdateCheckResult sanitized = UpdateCheckerService.parseGitHubReleaseJson(
                "1.3.0", spoofedUrlJson, "ImJopehhh/mappleauth");
        assertEquals(UpdateStatus.UPDATE_AVAILABLE, sanitized.status());
        assertEquals("https://github.com/ImJopehhh/mappleauth/releases/latest", sanitized.releaseUrl());

        List<String> javaLines = UpdateCheckerService.buildAdminNotificationLines(available, "Standalone", false);
        assertTrue(javaLines.stream().anyMatch(l -> l.contains("<click:open_url:'https://github.com/ImJopehhh/mappleauth/releases/tag/v1.3.1'>")));
        List<String> bedrockLines = UpdateCheckerService.buildAdminNotificationLines(available, "Standalone", true);
        assertTrue(bedrockLines.stream().noneMatch(l -> l.contains("<click:")));
        assertTrue(bedrockLines.stream().noneMatch(l -> l.contains("<gradient:")));
    }

    @Test
    void holdsPostStartupLogUntilStartupCompletesAndEnforcesPerUuidCooldown() {
        AtomicLong clock = new AtomicLong(10_000L);
        AtomicInteger loggedCount = new AtomicInteger(0);
        AtomicReference<UpdateCheckResult> loggedResult = new AtomicReference<>();

        UpdateCheckerService service = new UpdateCheckerService(
                "1.3.0",
                "Standalone",
                "ImJopehhh/mappleauth",
                url -> new UpdateCheckerService.HttpFetchResponse(200,
                        "{\"tag_name\":\"v1.3.2\",\"html_url\":\"https://github.com/ImJopehhh/mappleauth/releases/tag/v1.3.2\"}",
                        null),
                clock::get,
                21_600_000L,
                3_600_000L
        );

        Executor directExecutor = Runnable::run;
        service.startAsyncCheck(directExecutor, res -> {
            loggedCount.incrementAndGet();
            loggedResult.set(res);
        });

        assertEquals(0, loggedCount.get(), "Result must wait until startup completes before logging");
        assertTrue(service.getAvailableUpdate().isPresent());

        service.markStartupCompleted(res -> {
            loggedCount.incrementAndGet();
            loggedResult.set(res);
        });
        assertEquals(1, loggedCount.get(), "Post-startup log must emit once right after startup finishes");
        assertEquals("1.3.2", loggedResult.get().latestVersion());

        // Calling markStartupCompleted again does not duplicate log
        service.markStartupCompleted(res -> loggedCount.incrementAndGet());
        assertEquals(1, loggedCount.get());

        UUID adminId = UUID.randomUUID();
        assertTrue(service.tryAcquireNotifyCooldown(adminId));
        assertFalse(service.tryAcquireNotifyCooldown(adminId), "Second notification within cooldown must be suppressed");
        clock.addAndGet(3_600_001L);
        assertTrue(service.tryAcquireNotifyCooldown(adminId), "Notification should fire again once cooldown expires");
    }
}

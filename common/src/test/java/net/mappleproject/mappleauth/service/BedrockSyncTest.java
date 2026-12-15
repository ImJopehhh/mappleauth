package net.mappleproject.mappleauth.service;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.SyncToken;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.service.BedrockSyncService.PendingSjbSession;
import net.mappleproject.mappleauth.service.BedrockSyncService.ReclaimResult;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

public class BedrockSyncTest {

    @Test
    public void testSyncTokenExpiration() {
        Timestamp now = new Timestamp(System.currentTimeMillis());
        Timestamp past = new Timestamp(System.currentTimeMillis() - 1000);
        SyncToken expired = new SyncToken("123456", "2535400000000000", "BedrockUser", "JavaUser", now, past);
        assertTrue(expired.isExpired(), "Token with past timestamp must be expired");

        Timestamp future = new Timestamp(System.currentTimeMillis() + 600_000);
        SyncToken valid = new SyncToken("654321", "2535400000000000", "BedrockUser", "JavaUser", now, future);
        assertFalse(valid.isExpired(), "Token with future timestamp must not be expired");
    }

    @Test
    public void testPendingSjbSessionExpiration() {
        UUID javaUuid = UUID.randomUUID();
        UUID bedrockUuid = UUID.randomUUID();
        PendingSjbSession freshSession = new PendingSjbSession(javaUuid, "2535400000000000", "JavaUser", "BedrockUser", bedrockUuid, System.currentTimeMillis());
        assertFalse(freshSession.isExpired(), "Fresh session must not be expired");

        PendingSjbSession oldSession = new PendingSjbSession(javaUuid, "2535400000000000", "JavaUser", "BedrockUser", bedrockUuid, System.currentTimeMillis() - 40_000L);
        assertTrue(oldSession.isExpired(), "Session older than 30s must be expired");
    }

    @Test
    public void testBedrockLinkRecord() {
        UUID uuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());
        BedrockLink link = new BedrockLink("2535411122233344", "GamertagSteve", uuid, "Steve", now);

        assertEquals("2535411122233344", link.bedrockXuid());
        assertEquals("GamertagSteve", link.bedrockName());
        assertEquals(uuid, link.javaUuid());
        assertEquals("Steve", link.javaUsername());
        assertEquals(now, link.linkedAt());
    }

    @Test
    public void testPendingSjbSessionIdentitySeparation() {
        UUID javaUuid = UUID.randomUUID();
        UUID bedrockUuid = UUID.randomUUID();
        PendingSjbSession session = new PendingSjbSession(javaUuid, "2535400000000000", "Joselyz", "reknah8402", bedrockUuid, System.currentTimeMillis());

        assertEquals("Joselyz", session.javaUsername());
        assertEquals("reknah8402", session.bedrockUsername());
        assertNotEquals(session.javaUsername(), session.bedrockUsername());
    }

    @Test
    public void testReclaimOfficialUsernameRevokesCrackLinkAndPreservesSameOfficialLink() {
        PlatformAdapter platform = testPlatform();
        DatabaseManager db = new DatabaseManager(platform);
        UUID crackUuid = UUID.nameUUIDFromBytes("OfflinePlayer:joselyz".getBytes(StandardCharsets.UTF_8));
        UUID officialUuid = UUID.randomUUID();
        UUID bedrockUuid = new UUID(0L, 123456L);
        Timestamp now = new Timestamp(System.currentTimeMillis());

        BedrockLink crackLink = new BedrockLink("2535400000000001", "BedrockA", crackUuid, "joselyz", now);
        List<BedrockLink> storedLinks = new ArrayList<>(List.of(crackLink));
        List<String> deletedLinkNames = new ArrayList<>();
        List<String> deletedTokenNames = new ArrayList<>();

        BedrockSyncRepository repo = new BedrockSyncRepository(platform, db) {
            @Override
            public CompletableFuture<List<BedrockLink>> getAllLinks() {
                return CompletableFuture.completedFuture(new ArrayList<>(storedLinks));
            }

            @Override
            public CompletableFuture<Integer> deleteConflictingLinksByJavaName(String javaUsername, UUID optOfficialUuid) {
                deletedLinkNames.add(javaUsername + ":" + optOfficialUuid);
                int before = storedLinks.size();
                storedLinks.removeIf(l -> l.javaUsername().equalsIgnoreCase(javaUsername) && !l.javaUuid().equals(optOfficialUuid));
                return CompletableFuture.completedFuture(before - storedLinks.size());
            }

            @Override
            public CompletableFuture<Integer> deleteConflictingTokensByJavaName(String javaUsername, UUID optOfficialUuid) {
                deletedTokenNames.add(javaUsername + ":" + optOfficialUuid);
                return CompletableFuture.completedFuture(1);
            }

            @Override
            public CompletableFuture<Void> cleanExpiredTokens() {
                return CompletableFuture.completedFuture(null);
            }
        };
        AuthRepository authRepo = new AuthRepository(platform, db);
        FloodgateService floodgate = new FloodgateService(platform);
        BedrockSyncService service = new BedrockSyncService(platform, repo, authRepo, floodgate);

        service.registerPendingHandshake(crackUuid, "2535400000000001", "joselyz", "BedrockA", bedrockUuid);
        service.markActiveLinkedBedrock(crackUuid, "joselyz");
        assertTrue(service.isActiveLinkedBedrock(crackUuid));
        assertTrue(service.getCachedLinkByXuid("2535400000000001").isPresent());

        ReclaimResult reclaim = service.reclaimOfficialUsername(officialUuid, "Joselyz").join();
        assertEquals(1, reclaim.revokedLinks().size());
        assertEquals(crackUuid, reclaim.revokedLinks().get(0).javaUuid());
        assertTrue(service.getCachedLinkByXuid("2535400000000001").isEmpty());
        assertTrue(service.getCachedLinkByJavaUuid(crackUuid).isEmpty());
        assertFalse(service.isActiveLinkedBedrock(crackUuid));
        assertFalse(service.isActiveLinkedBedrockByUsername("joselyz"));
        assertFalse(service.isBedrockLoginInProgress("joselyz"));
        assertEquals(List.of("Joselyz:" + officialUuid), deletedLinkNames);
        assertEquals(List.of("Joselyz:" + officialUuid), deletedTokenNames);

        // Official's own link with matching officialUuid must NOT be revoked
        BedrockLink officialOwnLink = new BedrockLink("2535400000000002", "BedrockOwn", officialUuid, "Joselyz", now);
        storedLinks.add(officialOwnLink);
        service.loadCache();
        ReclaimResult second = service.reclaimOfficialUsername(officialUuid, "Joselyz").join();
        assertTrue(second.revokedLinks().isEmpty());
        assertTrue(service.getCachedLinkByJavaUuid(officialUuid).isPresent());
    }

    @Test
    public void testOfficialClaimConflictDetectionAndTokenTargetMismatch() {
        UUID crackUuid = UUID.nameUUIDFromBytes("OfflinePlayer:Joselyz".getBytes(StandardCharsets.UTF_8));
        UUID officialUuid = UUID.randomUUID();
        Timestamp now = new Timestamp(System.currentTimeMillis());
        BedrockLink crackLink = new BedrockLink("2535400000000001", "BedrockA", crackUuid, "Joselyz", now);

        AuthPlayer officialOwner = new AuthPlayer(officialUuid, "Joselyz", AccountType.OFFICIAL, null, true, null, null, now, now, "127.0.0.1");
        assertTrue(BedrockSyncService.isOfficialClaimConflict(crackLink, officialOwner));

        AuthPlayer crackRow = new AuthPlayer(crackUuid, "Joselyz", AccountType.CRACK, "hash", false, null, null, now, now, "127.0.0.1");
        assertFalse(BedrockSyncService.isOfficialClaimConflict(crackLink, crackRow));

        BedrockLink officialOwnLink = new BedrockLink("2535400000000002", "BedrockOwn", officialUuid, "Joselyz", now);
        assertFalse(BedrockSyncService.isOfficialClaimConflict(officialOwnLink, officialOwner));

        SyncToken crackToken = new SyncToken("123456", "PENDING", "BedrockA", "Joselyz", crackUuid, now, new Timestamp(System.currentTimeMillis() + 60_000L));
        assertFalse(BedrockSyncService.matchesTokenTargetUuid(crackToken, officialUuid));
        assertTrue(BedrockSyncService.matchesTokenTargetUuid(crackToken, crackUuid));

        String kickMsg = BedrockSyncService.buildOfficialClaimKickMiniMessage("Joselyz");
        assertFalse(kickMsg.contains("<gradient:"), "Bedrock disconnect message must avoid RGB gradients");
        assertTrue(kickMsg.contains("Joselyz"));
    }

    private PlatformAdapter testPlatform() {
        PluginConfig config = new PluginConfig() {
            @Override public void reload() {}
            @Override public boolean getBoolean(String path, boolean def) { return def; }
            @Override public int getInt(String path, int def) { return def; }
            @Override public long getLong(String path, long def) { return def; }
            @Override public String getString(String path, String def) {
                return "settings.bedrock.sjb-mode".equals(path) ? "BOTH" : def;
            }
            @Override public List<String> getStringList(String path) { return List.of(); }
        };
        return new PlatformAdapter() {
            private final Logger logger = Logger.getLogger("BedrockSyncTest");
            @Override public Logger getLogger() { return logger; }
            @Override public Path getDataDirectory() { return Path.of("."); }
            @Override public PluginConfig getConfig() { return config; }
            @Override public PluginExecutors getExecutors() { return null; }
            @Override public boolean isProxy() { return false; }
            @Override public boolean isPluginEnabled(String pluginName) { return false; }
            @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
            @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
            @Override public Collection<PlatformPlayer> getOnlinePlayers() { return List.of(); }
            @Override public void runAsync(Runnable task) { task.run(); }
            @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) { return () -> {}; }
            @Override public void broadcastWithPermission(String permission, String miniMessage) {}
            @Override public void debug(String subPrefix, String message) {}
        };
    }
}

package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.platform.CancellableTask;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.common.platform.PluginConfig;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.DatabaseManager;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.mojang.MojangService;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

class ProxyCommandProcessorTest {

    @Test
    void consoleCanExecuteMauthHelpAndReload() {
        AtomicBoolean reloaded = new AtomicBoolean(false);
        ProxyCommandProcessor processor = createProcessor(reloaded);
        RecordingSender console = new RecordingSender(true);

        processor.executeMemberCommand(console, "mauth", new String[0]);
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("ADMINISTRATOR COMMANDS")),
                "Console /mauth with no args should show admin help");
        assertFalse(console.messages.stream().anyMatch(m -> m.contains("in-game")));

        console.messages.clear();
        processor.executeMemberCommand(console, "mauth", new String[]{"help"});
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("ADMINISTRATOR COMMANDS")));

        console.messages.clear();
        processor.executeMemberCommand(console, "mauth", new String[]{"reload"});
        assertTrue(reloaded.get(), "Console /mauth reload must trigger reload callback");
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("reloaded")));
    }

    @Test
    void consoleRejectsPlayerOnlySubcommandsOnMauth() {
        ProxyCommandProcessor processor = createProcessor(new AtomicBoolean(false));
        RecordingSender console = new RecordingSender(true);

        processor.executeMemberCommand(console, "mauth", new String[]{"login", "secret"});
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("in-game")));

        console.messages.clear();
        processor.executeMemberCommand(console, "mauth", new String[]{"profile"});
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("Usage: /mauthadmin profile")));
    }

    @Test
    void consoleRoutesAdminSubcommandsViaMauth() {
        ProxyCommandProcessor processor = createProcessor(new AtomicBoolean(false));
        RecordingSender console = new RecordingSender(true);

        processor.executeMemberCommand(console, "mauth", new String[]{"lock"});
        assertTrue(console.messages.stream().anyMatch(m -> m.contains("Usage: /mauthadmin lock")));
    }

    @Test
    void filtersAndSortsAdminAndMemberTabCompletions() {
        ProxyCommandProcessor processor = createProcessor(new AtomicBoolean(false));
        RecordingSender admin = new RecordingSender(true);

        assertEquals(List.of("password"),
                processor.suggestAdminCommand(admin, new String[]{"pass"}));
        assertEquals(List.of("code", "set"),
                processor.suggestAdminCommand(admin, new String[]{"password", ""}));
        assertEquals(List.of("code"),
                processor.suggestAdminCommand(admin, new String[]{"password", "co"}));
        assertTrue(processor.suggestAdminCommand(admin, new String[]{"password", "code", "Alex", "1"}).containsAll(
                List.of("10m", "15m", "1h")));
        assertEquals(List.of("register", "resetpassword"),
                processor.suggestMemberCommand("mauth", new String[]{"re"}));

        // Placeholder hints on /resetpassword, /login, /register, /changepassword, and admin commands
        assertEquals(List.of("<code>"),
                processor.suggestMemberCommand("resetpassword", new String[]{""}));
        assertEquals(List.of(),
                processor.suggestMemberCommand("resetpassword", new String[]{"8KVE"}));
        assertEquals(List.of("<newPassword>"),
                processor.suggestMemberCommand("resetpassword", new String[]{"8KVE", ""}));
        assertEquals(List.of("<repeatPassword>"),
                processor.suggestMemberCommand("resetpassword", new String[]{"8KVE", "myPass123", ""}));
        assertEquals(List.of("<password>"),
                processor.suggestMemberCommand("login", new String[]{""}));
        assertEquals(List.of("<confirmPassword>"),
                processor.suggestMemberCommand("register", new String[]{"pass123", ""}));
        assertEquals(List.of("<newPassword>"),
                processor.suggestMemberCommand("mauth", new String[]{"resetpassword", "8KVE", ""}));

        // /sync is explicitly excluded from placeholder hints
        assertEquals(List.of("unlink"),
                processor.suggestMemberCommand("sync", new String[]{""}));
        assertEquals(List.of(),
                processor.suggestMemberCommand("mauth", new String[]{"sync", "12"}));

        assertEquals(List.of("<ipAddress>"),
                processor.suggestAdminCommand(admin, new String[]{"checkip", ""}));
        assertEquals(List.of("<bedrockXuid>"),
                processor.suggestAdminCommand(admin, new String[]{"forcelink", "Steve", ""}));
        assertEquals(List.of("[gamertag]"),
                processor.suggestAdminCommand(admin, new String[]{"forcelink", "Steve", "123456", ""}));
        assertEquals(List.of("<newPassword>"),
                processor.suggestAdminCommand(admin, new String[]{"password", "set", "Steve", ""}));
    }

    private ProxyCommandProcessor createProcessor(AtomicBoolean reloaded) {
        StubConfig config = new StubConfig();
        StubPlatform platform = new StubPlatform(config);
        DatabaseManager db = new DatabaseManager(platform);
        AuthRepository authRepo = new AuthRepository(platform, db);
        MojangService mojangService = new MojangService(platform, null);
        FloodgateService floodgate = new FloodgateService(platform);
        ProxyBridgeMessenger messenger = new ProxyBridgeMessenger() {
            @Override
            public void sendToCurrentBackend(UUID playerUuid, byte[] signedPayload) {}
            @Override
            public void connectPlayer(UUID playerUuid, String serverName) {}
            @Override
            public void disconnectPlayer(UUID playerUuid, String miniMessageReason) {}
        };
        ProxySessionManager sessionManager = new ProxySessionManager(
                platform, authRepo, mojangService, floodgate, null, null, null, messenger, false
        );
        return new ProxyCommandProcessor(
                platform, authRepo, null, null, floodgate, null, null, sessionManager, () -> reloaded.set(true)
        );
    }

    private static final class RecordingSender implements PlatformCommandSender {
        final List<String> messages = new ArrayList<>();
        final boolean perm;

        RecordingSender(boolean perm) {
            this.perm = perm;
        }

        @Override
        public String getName() {
            return "CONSOLE";
        }

        @Override
        public boolean hasPermission(String permission) {
            return perm;
        }

        @Override
        public void sendMiniMessage(String miniMessage) {
            messages.add(miniMessage);
        }
    }

    private static final class StubConfig implements PluginConfig {
        @Override public void reload() {}
        @Override public boolean getBoolean(String path, boolean def) { return def; }
        @Override public int getInt(String path, int def) { return def; }
        @Override public long getLong(String path, long def) { return def; }
        @Override public String getString(String path, String def) { return def; }
        @Override public List<String> getStringList(String path) { return List.of(); }
    }

    private static final class StubPlatform implements PlatformAdapter {
        private final PluginConfig config;
        private final Logger logger = Logger.getLogger("ProxyCommandProcessorTest");

        StubPlatform(PluginConfig config) {
            this.config = config;
        }

        @Override public Logger getLogger() { return logger; }
        @Override public Path getDataDirectory() { return Path.of("."); }
        @Override public PluginConfig getConfig() { return config; }
        @Override public PluginExecutors getExecutors() { return null; }
        @Override public boolean isProxy() { return true; }
        @Override public boolean isPluginEnabled(String pluginName) { return false; }
        @Override public Optional<PlatformPlayer> getPlayer(UUID uuid) { return Optional.empty(); }
        @Override public Optional<PlatformPlayer> getPlayer(String username) { return Optional.empty(); }
        @Override public Collection<PlatformPlayer> getOnlinePlayers() { return List.of(); }
        @Override public void runAsync(Runnable task) { task.run(); }
        @Override public CancellableTask runAsyncTimer(Runnable task, long delaySeconds, long periodSeconds) {
            return () -> {};
        }
        @Override public void broadcastWithPermission(String permission, String miniMessage) {}
    }
}

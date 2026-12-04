package net.mappleproject.mappleauth.common.platform;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Installs environment-specific {@code config.yml} files on first run.
 */
public final class ConfigTemplateInstaller {

    public enum EnvironmentProfile {
        STANDALONE("configs/config-standalone.yml"),
        PROXY("configs/config-proxy.yml"),
        PAPER_BRIDGE("configs/config-paper-bridge.yml");

        private final String resourcePath;

        EnvironmentProfile(String resourcePath) {
            this.resourcePath = resourcePath;
        }

        public String resourcePath() {
            return resourcePath;
        }
    }

    private static final String BLANK_SECRET_LINE = "shared-secret: \"\"";

    private ConfigTemplateInstaller() {
    }

    /**
     * Copies the appropriate config template to {@code dataDir/config.yml} if missing.
     *
     * @return {@code true} if a new proxy secret was automatically generated during installation.
     */
    public static boolean installIfMissing(Path dataDir, EnvironmentProfile profile, ClassLoader classLoader) throws IOException {
        Objects.requireNonNull(dataDir, "dataDir must not be null");
        Objects.requireNonNull(profile, "profile must not be null");

        Path target = dataDir.resolve("config.yml");
        if (Files.exists(target)) {
            return false;
        }
        Files.createDirectories(dataDir);

        String content;
        try (InputStream in = classLoader.getResourceAsStream(profile.resourcePath())) {
            if (in == null) {
                throw new IOException("Missing bundled config template resource: " + profile.resourcePath());
            }
            content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }

        boolean generatedSecret = false;
        if (profile == EnvironmentProfile.PROXY && content.contains(BLANK_SECRET_LINE)) {
            String generated = generateSecretHex(24);
            content = content.replace(BLANK_SECRET_LINE, "shared-secret: \"" + generated + "\"");
            generatedSecret = true;
        }

        Files.writeString(target, content, StandardCharsets.UTF_8);
        return generatedSecret;
    }

    public static String generateSecretHex(int numBytes) {
        byte[] bytes = new byte[Math.max(16, numBytes)];
        new SecureRandom().nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}

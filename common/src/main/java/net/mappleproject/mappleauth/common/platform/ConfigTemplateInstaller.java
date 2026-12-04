package net.mappleproject.mappleauth.common.platform;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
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
        return writeTemplate(target, profile, classLoader);
    }

    /**
     * Backs up an existing {@code dataDir/config.yml} to a non-clobbering backup file
     * and installs the requested {@link EnvironmentProfile} template in its place.
     */
    public static Path backupAndReplaceWithProfile(
            Path dataDir,
            EnvironmentProfile profile,
            String backupFileName,
            ClassLoader classLoader
    ) throws IOException {
        Objects.requireNonNull(dataDir, "dataDir must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(backupFileName, "backupFileName must not be null");

        Files.createDirectories(dataDir);
        Path target = dataDir.resolve("config.yml");
        Path backupPath = resolveUniqueBackupPath(dataDir, backupFileName);
        if (Files.exists(target)) {
            Files.move(target, backupPath, StandardCopyOption.REPLACE_EXISTING);
        }
        writeTemplate(target, profile, classLoader);
        return backupPath;
    }

    private static Path resolveUniqueBackupPath(Path dataDir, String backupFileName) {
        Path candidate = dataDir.resolve(backupFileName);
        if (!Files.exists(candidate)) {
            return candidate;
        }
        String stem = backupFileName;
        String ext = "";
        int dotIdx = backupFileName.lastIndexOf('.');
        if (dotIdx > 0) {
            stem = backupFileName.substring(0, dotIdx);
            ext = backupFileName.substring(dotIdx);
        }
        long ts = System.currentTimeMillis();
        Path timestamped = dataDir.resolve(stem + "." + ts + ext);
        int counter = 1;
        while (Files.exists(timestamped)) {
            timestamped = dataDir.resolve(stem + "." + ts + "-" + counter + ext);
            counter++;
        }
        return timestamped;
    }

    private static boolean writeTemplate(Path target, EnvironmentProfile profile, ClassLoader classLoader) throws IOException {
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

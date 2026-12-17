package net.mappleproject.mappleauth.common.platform;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Installs environment-specific {@code config.yml} files on first run.
 */
public final class ConfigTemplateInstaller {

    public enum EnvironmentProfile {
        STANDALONE("configs/config-standalone.yml"),
        PROXY("configs/config-proxy.yml"),
        PAPER_BRIDGE("configs/config-auth-lobby.yml");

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

    /**
     * Merges any missing keys or sections from the bundled {@link EnvironmentProfile} template
     * into an existing {@code dataDir/config.yml} without overwriting existing values or comments.
     *
     * @return {@code true} if the existing {@code config.yml} was updated on disk.
     */
    public static boolean syncMissingDefaults(Path dataDir, EnvironmentProfile profile, ClassLoader classLoader) throws IOException {
        Objects.requireNonNull(dataDir, "dataDir must not be null");
        Objects.requireNonNull(profile, "profile must not be null");
        Objects.requireNonNull(classLoader, "classLoader must not be null");

        Path target = dataDir.resolve("config.yml");
        if (!Files.isRegularFile(target)) {
            return false;
        }

        String templateContent = loadTemplateContent(profile, classLoader);
        String existingContent = Files.readString(target, StandardCharsets.UTF_8);

        Map<String, Object> templateMap = parseYamlMap(templateContent);
        Map<String, Object> existingMap = parseYamlMap(existingContent);
        if (templateMap == null || existingMap == null) {
            return false;
        }

        List<List<String>> missingPaths = new ArrayList<>();
        collectMissingPaths(templateMap, existingMap, List.of(), missingPaths);
        if (missingPaths.isEmpty()) {
            return false;
        }

        String lineSep = existingContent.contains("\r\n") ? "\r\n" : "\n";
        List<String> templateLines = splitLines(templateContent);
        List<String> mergedLines = new ArrayList<>(splitLines(existingContent));

        boolean changed = false;
        for (List<String> missingPath : missingPaths) {
            List<String> block = extractTemplateBlock(templateLines, missingPath);
            if (block.isEmpty()) {
                continue;
            }
            if (missingPath.size() <= 1) {
                if (!mergedLines.isEmpty() && !mergedLines.get(mergedLines.size() - 1).isBlank()) {
                    mergedLines.add("");
                }
                mergedLines.addAll(block);
                changed = true;
            } else {
                List<String> parentPath = missingPath.subList(0, missingPath.size() - 1);
                int[] parentRange = findSectionRange(mergedLines, parentPath);
                if (parentRange != null) {
                    int insertPos = parentRange[1] + 1;
                    mergedLines.add(insertPos, "");
                    mergedLines.addAll(insertPos + 1, block);
                    changed = true;
                }
            }
        }

        if (!changed) {
            return false;
        }

        String result = String.join(lineSep, mergedLines) + lineSep;
        // Validate merged YAML before persisting
        if (parseYamlMap(result) == null) {
            return false;
        }
        Files.writeString(target, result, StandardCharsets.UTF_8);
        return true;
    }

    private static String loadTemplateContent(EnvironmentProfile profile, ClassLoader classLoader) throws IOException {
        try (InputStream in = classLoader.getResourceAsStream(profile.resourcePath())) {
            if (in == null) {
                throw new IOException("Missing bundled config template resource: " + profile.resourcePath());
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseYamlMap(String content) {
        try {
            LoaderOptions options = new LoaderOptions();
            options.setMaxAliasesForCollections(50);
            Yaml yaml = new Yaml(new SafeConstructor(options));
            Object loaded = yaml.load(content);
            if (loaded instanceof Map<?, ?> map) {
                return (Map<String, Object>) map;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static void collectMissingPaths(
            Map<String, Object> templateMap,
            Map<String, Object> existingMap,
            List<String> prefix,
            List<List<String>> out
    ) {
        for (Map.Entry<String, Object> entry : templateMap.entrySet()) {
            String key = String.valueOf(entry.getKey());
            List<String> path = new ArrayList<>(prefix.size() + 1);
            path.addAll(prefix);
            path.add(key);

            if ("auth-lobby".equals(key)
                    && prefix.size() == 1
                    && "proxy".equals(prefix.get(0))
                    && existingMap.containsKey("bridge")) {
                // Preserve legacy proxy.bridge section without injecting a duplicate proxy.auth-lobby block
                continue;
            }
            if (!existingMap.containsKey(key) || (existingMap.get(key) == null && entry.getValue() instanceof Map<?, ?>)) {
                out.add(path);
                continue;
            }
            Object tmplVal = entry.getValue();
            Object existVal = existingMap.get(key);
            if (tmplVal instanceof Map<?, ?> tmplChild && existVal instanceof Map<?, ?> existChild) {
                collectMissingPaths((Map<String, Object>) tmplChild, (Map<String, Object>) existChild, path, out);
            }
        }
    }

    private static List<String> splitLines(String text) {
        String normalized = text.replace("\r\n", "\n").replace("\r", "\n");
        String[] arr = normalized.split("\n", -1);
        List<String> list = new ArrayList<>(arr.length);
        for (int i = 0; i < arr.length; i++) {
            if (i == arr.length - 1 && arr[i].isEmpty()) {
                break;
            }
            list.add(arr[i]);
        }
        return list;
    }

    private static List<String> extractTemplateBlock(List<String> templateLines, List<String> pathSegments) {
        int[] range = findSectionRange(templateLines, pathSegments);
        if (range == null) {
            return List.of();
        }
        int keyLine = range[0];
        int lastChildLine = range[1];
        int keyIndent = range[2];

        int blockStart = keyLine;
        for (int i = keyLine - 1; i >= 0; i--) {
            String line = templateLines.get(i);
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                break;
            }
            int indent = leadingSpaces(line);
            if (trimmed.startsWith("#") && indent == keyIndent) {
                blockStart = i;
            } else {
                break;
            }
        }

        return new ArrayList<>(templateLines.subList(blockStart, lastChildLine + 1));
    }

    private record KeyFrame(int indent, String key) {}

    private static int[] findSectionRange(List<String> lines, List<String> targetPath) {
        Deque<KeyFrame> stack = new ArrayDeque<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("-")) {
                continue;
            }
            String key = extractMappingKey(trimmed);
            if (key == null) {
                continue;
            }
            int indent = leadingSpaces(line);
            while (!stack.isEmpty() && stack.peekLast().indent() >= indent) {
                stack.removeLast();
            }
            stack.addLast(new KeyFrame(indent, key));

            if (matchesPath(stack, targetPath)) {
                int lastChild = i;
                for (int j = i + 1; j < lines.size(); j++) {
                    String nextLine = lines.get(j);
                    String nextTrimmed = nextLine.trim();
                    if (nextTrimmed.isEmpty() || nextTrimmed.startsWith("#")) {
                        continue;
                    }
                    int nextIndent = leadingSpaces(nextLine);
                    if (nextIndent <= indent) {
                        break;
                    }
                    lastChild = j;
                }
                return new int[]{i, lastChild, indent};
            }
        }
        return null;
    }

    private static boolean matchesPath(Deque<KeyFrame> stack, List<String> targetPath) {
        if (stack.size() != targetPath.size()) {
            return false;
        }
        int idx = 0;
        for (KeyFrame frame : stack) {
            if (!frame.key().equals(targetPath.get(idx++))) {
                return false;
            }
        }
        return true;
    }

    private static String extractMappingKey(String trimmedLine) {
        int colonIdx = trimmedLine.indexOf(':');
        if (colonIdx <= 0) {
            return null;
        }
        if (colonIdx < trimmedLine.length() - 1 && !Character.isWhitespace(trimmedLine.charAt(colonIdx + 1))) {
            return null;
        }
        String rawKey = trimmedLine.substring(0, colonIdx).trim();
        if ((rawKey.startsWith("\"") && rawKey.endsWith("\"")) || (rawKey.startsWith("'") && rawKey.endsWith("'"))) {
            if (rawKey.length() >= 2) {
                rawKey = rawKey.substring(1, rawKey.length() - 1);
            }
        }
        return rawKey.isEmpty() ? null : rawKey;
    }

    private static int leadingSpaces(String line) {
        int count = 0;
        while (count < line.length() && line.charAt(count) == ' ') {
            count++;
        }
        return count;
    }

    private static boolean writeTemplate(Path target, EnvironmentProfile profile, ClassLoader classLoader) throws IOException {
        String content = loadTemplateContent(profile, classLoader);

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

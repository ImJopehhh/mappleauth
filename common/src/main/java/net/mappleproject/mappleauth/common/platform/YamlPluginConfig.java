package net.mappleproject.mappleauth.common.platform;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Safe SnakeYAML-backed {@link PluginConfig} for Proxy runtimes and unit tests.
 */
public class YamlPluginConfig implements PluginConfig {

    private final Path sourceFile;
    private final AtomicReference<Map<String, Object>> root = new AtomicReference<>(Collections.emptyMap());

    public YamlPluginConfig(Path sourceFile) {
        this.sourceFile = sourceFile;
        reload();
    }

    public YamlPluginConfig(Map<String, Object> rootMap) {
        this.sourceFile = null;
        this.root.set(rootMap != null ? rootMap : Collections.emptyMap());
    }

    public static YamlPluginConfig fromInputStream(InputStream in) {
        YamlPluginConfig cfg = new YamlPluginConfig((Path) null);
        if (in != null) {
            cfg.root.set(parse(in));
        }
        return cfg;
    }

    @Override
    public void reload() {
        if (sourceFile == null || !Files.exists(sourceFile)) {
            return;
        }
        try (InputStream in = Files.newInputStream(sourceFile)) {
            root.set(parse(in));
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load YAML configuration from " + sourceFile, e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parse(InputStream in) {
        LoaderOptions options = new LoaderOptions();
        options.setMaxAliasesForCollections(50);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        Object loaded = yaml.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
        if (loaded instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        return Collections.emptyMap();
    }

    @Override
    public String getString(String path, String defaultValue) {
        Object val = lookup(path);
        return val != null ? String.valueOf(val) : defaultValue;
    }

    @Override
    public int getInt(String path, int defaultValue) {
        Object val = lookup(path);
        if (val instanceof Number num) {
            return num.intValue();
        }
        if (val instanceof String s) {
            try {
                return Integer.parseInt(s.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return defaultValue;
    }

    @Override
    public long getLong(String path, long defaultValue) {
        Object val = lookup(path);
        if (val instanceof Number num) {
            return num.longValue();
        }
        if (val instanceof String s) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return defaultValue;
    }

    @Override
    public boolean getBoolean(String path, boolean defaultValue) {
        Object val = lookup(path);
        if (val instanceof Boolean b) {
            return b;
        }
        if (val instanceof String s) {
            String trimmed = s.trim();
            if ("true".equalsIgnoreCase(trimmed)) return true;
            if ("false".equalsIgnoreCase(trimmed)) return false;
        }
        return defaultValue;
    }

    @Override
    public List<String> getStringList(String path) {
        Object val = lookup(path);
        if (val instanceof List<?> rawList) {
            List<String> out = new ArrayList<>(rawList.size());
            for (Object item : rawList) {
                if (item != null) {
                    out.add(String.valueOf(item));
                }
            }
            return Collections.unmodifiableList(out);
        }
        return List.of();
    }

    private Object lookup(String path) {
        if (path == null || path.isEmpty()) {
            return null;
        }
        Map<String, Object> current = root.get();
        if (current == null || current.isEmpty()) {
            return null;
        }
        String[] parts = path.split("\\.");
        Object cursor = current;
        for (String part : parts) {
            if (!(cursor instanceof Map<?, ?> map)) {
                return null;
            }
            cursor = map.get(part);
            if (cursor == null) {
                return null;
            }
        }
        return cursor;
    }
}

package net.mappleproject.mappleauth.mojang;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.database.MojangCacheRepository;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.logging.Level;
import java.util.regex.Pattern;

public class MojangService {

    static {
        // Paksa JVM untuk memprioritaskan rute IPv4 guna mencegah request hang pada AAAA record
        System.setProperty("java.net.preferIPv4Addresses", "true");
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private static final int MAX_L1_CACHE_ENTRIES = 10_000;
    private static final long L1_CACHE_TTL_MILLIS = Duration.ofMinutes(5).toMillis();
    private static final Pattern VALID_MINECRAFT_NAME = Pattern.compile("^[a-zA-Z0-9_]{1,16}$");

    private final PlatformAdapter plugin;
    private final MojangCacheRepository cacheRepository;
    private final HttpClient httpClient;
    private final long cacheDurationMillis;
    private final CircuitBreaker circuitBreaker;
    private final Map<String, L1CacheEntry> l1Cache = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<MojangLookupResult>> inFlightLookups = new ConcurrentHashMap<>();
    private final Object l1EvictionLock = new Object();

    public enum LookupStatus {
        OFFICIAL,
        NOT_FOUND,
        UNAVAILABLE
    }

    public record MojangLookupResult(LookupStatus status, UUID uuid) {
        public static MojangLookupResult official(UUID uuid) {
            return new MojangLookupResult(LookupStatus.OFFICIAL, uuid);
        }

        public static MojangLookupResult notFound() {
            return new MojangLookupResult(LookupStatus.NOT_FOUND, null);
        }

        public static MojangLookupResult unavailable() {
            return new MojangLookupResult(LookupStatus.UNAVAILABLE, null);
        }
    }

    public static class CircuitBreaker {
        private final int failureThreshold;
        private final long openDurationMillis;
        private final LongSupplier clock;
        private int consecutiveFailures = 0;
        private long openUntilMillis = 0L;

        public CircuitBreaker(int failureThreshold, long openDurationMillis) {
            this(failureThreshold, openDurationMillis, System::currentTimeMillis);
        }

        public CircuitBreaker(int failureThreshold, long openDurationMillis, LongSupplier clock) {
            this.failureThreshold = Math.max(1, failureThreshold);
            this.openDurationMillis = Math.max(1L, openDurationMillis);
            this.clock = Objects.requireNonNull(clock, "clock must not be null");
        }

        public synchronized boolean isOpen() {
            if (openUntilMillis == 0L) {
                return false;
            }
            long now = clock.getAsLong();
            if (now >= openUntilMillis) {
                // Cooldown expired: transition to half-open so one probe failure re-trips quickly,
                // while a single success resets consecutiveFailures to 0.
                openUntilMillis = 0L;
                consecutiveFailures = Math.max(0, failureThreshold - 1);
                return false;
            }
            return true;
        }

        public synchronized void recordFailure() {
            consecutiveFailures++;
            if (consecutiveFailures >= failureThreshold) {
                openUntilMillis = clock.getAsLong() + openDurationMillis;
            }
        }

        public synchronized void recordSuccess() {
            consecutiveFailures = 0;
            openUntilMillis = 0L;
        }
    }

    private record L1CacheEntry(LookupStatus status, UUID uuid, long expiresAtMillis) {
        boolean isExpired(long now) {
            return now >= expiresAtMillis;
        }
    }

    public record SessionResult(boolean verified, UUID onlineUuid, String exactName, String texturesValue, String texturesSignature) {
        public static SessionResult failed() {
            return new SessionResult(false, null, null, null, null);
        }
    }

    public MojangService(PlatformAdapter plugin, MojangCacheRepository cacheRepository) {
        this.plugin = plugin;
        this.cacheRepository = cacheRepository;
        this.httpClient = HttpClient.newBuilder()
                .executor(PluginExecutors.safeDbExecutor(plugin))
                .connectTimeout(Duration.ofSeconds(3))
                .build();
        int cacheHours = plugin.getConfig().getInt("settings.mojang-cache-hours", 24);
        this.cacheDurationMillis = Duration.ofHours(cacheHours).toMillis();

        int failureThreshold = plugin.getConfig().getInt("settings.security.mojang-circuit-breaker.failure-threshold", 5);
        long cooldownSeconds = plugin.getConfig().getLong("settings.security.mojang-circuit-breaker.cooldown-seconds", 30L);
        this.circuitBreaker = new CircuitBreaker(failureThreshold, Duration.ofSeconds(Math.max(1L, cooldownSeconds)).toMillis());
    }

    /**
     * 3-state lookup for whether a username belongs to an official Mojang account:
     * OFFICIAL, NOT_FOUND, or UNAVAILABLE (never written to persistent L2 cache).
     */
    static boolean isValidLookupUsername(String username) {
        return username != null && VALID_MINECRAFT_NAME.matcher(username).matches();
    }

    public CompletableFuture<MojangLookupResult> lookupOfficialProfile(String username) {
        if (!isValidLookupUsername(username)) {
            return CompletableFuture.completedFuture(MojangLookupResult.notFound());
        }

        String key = username.toLowerCase(Locale.ROOT);
        long now = System.currentTimeMillis();
        L1CacheEntry l1Hit = l1Cache.get(key);
        if (l1Hit != null && !l1Hit.isExpired(now)) {
            return CompletableFuture.completedFuture(
                    l1Hit.status() == LookupStatus.OFFICIAL
                            ? MojangLookupResult.official(l1Hit.uuid())
                            : MojangLookupResult.notFound()
            );
        }

        CompletableFuture<MojangLookupResult> existing = inFlightLookups.get(key);
        if (existing != null) {
            return existing;
        }

        CompletableFuture<MojangLookupResult> future = cacheRepository.getCached(username, cacheDurationMillis)
                .thenCompose(optCached -> {
                    if (optCached.isPresent()) {
                        var cached = optCached.get();
                        MojangLookupResult result = cached.isOfficial()
                                ? MojangLookupResult.official(cached.mojangUuid())
                                : MojangLookupResult.notFound();
                        putL1Cache(key, result);
                        return CompletableFuture.completedFuture(result);
                    }

                    if (circuitBreaker.isOpen()) {
                        return CompletableFuture.completedFuture(MojangLookupResult.unavailable());
                    }

                    return queryPrimaryMojangApi(username, key);
                });

        inFlightLookups.put(key, future);
        future.whenComplete((res, ex) -> inFlightLookups.remove(key, future));
        return future;
    }

    private CompletableFuture<MojangLookupResult> queryPrimaryMojangApi(String username, String key) {
        String url = "https://api.mojang.com/users/profiles/minecraft/" + username;
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(3))
                .header("User-Agent", "MappleAuth-Auth/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenCompose(response -> {
                    int statusCode = response.statusCode();
                    if (statusCode == 200) {
                        try {
                            JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                            String rawId = json.get("id").getAsString();
                            UUID mojangUuid = parseUndashedUuid(rawId);
                            circuitBreaker.recordSuccess();
                            MojangLookupResult result = MojangLookupResult.official(mojangUuid);
                            putL1Cache(key, result);
                            cacheRepository.cacheResult(username, true, mojangUuid);
                            return CompletableFuture.completedFuture(result);
                        } catch (Exception e) {
                            plugin.getLogger().log(Level.WARNING, "Failed parsing Mojang profile response for: " + username, e);
                            circuitBreaker.recordFailure();
                            return CompletableFuture.completedFuture(MojangLookupResult.unavailable());
                        }
                    } else if (statusCode == 404 || statusCode == 204) {
                        circuitBreaker.recordSuccess();
                        MojangLookupResult result = MojangLookupResult.notFound();
                        putL1Cache(key, result);
                        cacheRepository.cacheResult(username, false, null);
                        return CompletableFuture.completedFuture(result);
                    } else {
                        return queryFallbackProfileApi(username, key);
                    }
                }).exceptionallyCompose(ex -> {
                    plugin.getLogger().log(Level.WARNING, "Primary Mojang API timed out or failed for " + username + " (" + ex.getMessage() + "), trying fallback...");
                    return queryFallbackProfileApi(username, key);
                });
    }

    private CompletableFuture<MojangLookupResult> queryFallbackProfileApi(String username, String key) {
        String fallbackUrl = "https://playerdb.co/api/player/minecraft/" + username;
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(fallbackUrl))
                .timeout(Duration.ofSeconds(3))
                .header("User-Agent", "MappleAuth-Auth/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenApply(response -> {
                    int statusCode = response.statusCode();
                    if (statusCode == 200) {
                        try {
                            JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                            boolean success = json.has("success") && json.get("success").getAsBoolean();
                            if (success && json.has("data")) {
                                JsonObject player = json.getAsJsonObject("data").getAsJsonObject("player");
                                String rawId = player.get("raw_id").getAsString();
                                UUID mojangUuid = parseUndashedUuid(rawId);
                                circuitBreaker.recordSuccess();
                                MojangLookupResult result = MojangLookupResult.official(mojangUuid);
                                putL1Cache(key, result);
                                cacheRepository.cacheResult(username, true, mojangUuid);
                                plugin.debug("Fallback API confirmed " + username + " as OFFICIAL.");
                                return result;
                            }
                            String code = json.has("code") ? json.get("code").getAsString() : "";
                            if ("minecraft.invalid_username".equals(code) || "player.not_found".equals(code)) {
                                circuitBreaker.recordSuccess();
                                MojangLookupResult result = MojangLookupResult.notFound();
                                putL1Cache(key, result);
                                cacheRepository.cacheResult(username, false, null);
                                return result;
                            }
                        } catch (Exception e) {
                            plugin.getLogger().warning("Error parsing fallback API for: " + username);
                        }
                    } else if (statusCode == 404) {
                        circuitBreaker.recordSuccess();
                        MojangLookupResult result = MojangLookupResult.notFound();
                        putL1Cache(key, result);
                        cacheRepository.cacheResult(username, false, null);
                        return result;
                    }

                    circuitBreaker.recordFailure();
                    return MojangLookupResult.unavailable();
                }).exceptionally(ex -> {
                    plugin.getLogger().warning("Both Mojang and Fallback APIs failed for " + username + ": " + ex.getMessage());
                    circuitBreaker.recordFailure();
                    return MojangLookupResult.unavailable();
                });
    }

    private void putL1Cache(String key, MojangLookupResult result) {
        if (result.status() == LookupStatus.UNAVAILABLE) {
            return;
        }
        long now = System.currentTimeMillis();
        if (l1Cache.size() >= MAX_L1_CACHE_ENTRIES && !l1Cache.containsKey(key)) {
            synchronized (l1EvictionLock) {
                if (l1Cache.size() >= MAX_L1_CACHE_ENTRIES) {
                    l1Cache.entrySet().removeIf(entry -> entry.getValue().isExpired(now));
                    if (l1Cache.size() >= MAX_L1_CACHE_ENTRIES) {
                        int toRemove = Math.max(1, MAX_L1_CACHE_ENTRIES / 4);
                        Iterator<String> it = l1Cache.keySet().iterator();
                        while (it.hasNext() && toRemove > 0) {
                            it.next();
                            it.remove();
                            toRemove--;
                        }
                    }
                }
            }
        }
        l1Cache.put(key, new L1CacheEntry(result.status(), result.uuid(), now + L1_CACHE_TTL_MILLIS));
    }

    /**
     * Memeriksa apakah username terdaftar di database resmi Mojang (Official Account).
     */
    public CompletableFuture<Boolean> isOfficialUsername(String username) {
        return lookupOfficialProfile(username).thenApply(res -> res.status() == LookupStatus.OFFICIAL);
    }

    /**
     * @deprecated Gunakan {@link #isOfficialUsername(String)}
     */
    @Deprecated
    public CompletableFuture<Boolean> isPremiumUsername(String username) {
        return isOfficialUsername(username);
    }

    /**
     * Mendapatkan UUID resmi Mojang jika username terdaftar sebagai akun Official.
     */
    public CompletableFuture<Optional<UUID>> getOfficialUuid(String username) {
        return lookupOfficialProfile(username).thenApply(res ->
                res.status() == LookupStatus.OFFICIAL ? Optional.ofNullable(res.uuid()) : Optional.empty()
        );
    }

    /**
     * @deprecated Gunakan {@link #getOfficialUuid(String)}
     */
    @Deprecated
    public CompletableFuture<Optional<UUID>> getMojangUuid(String username) {
        return getOfficialUuid(username);
    }

    /**
     * Verifikasi session login dengan Mojang Session Server (hasJoined).
     */
    public CompletableFuture<SessionResult> verifySession(String username, String serverHash, String ip) {
        String url = "https://sessionserver.mojang.com/session/minecraft/hasJoined?username="
                + username
                + "&serverId="
                + serverHash;

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("User-Agent", "MappleAuth-Auth/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenApply(response -> {
                    if (response.statusCode() == 200) {
                        try {
                            JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                            String rawId = json.get("id").getAsString();
                            String name = json.get("name").getAsString();
                            UUID mojangUuid = parseUndashedUuid(rawId);

                            String textureValue = null;
                            String textureSignature = null;
                            if (json.has("properties")) {
                                JsonArray props = json.getAsJsonArray("properties");
                                for (JsonElement elem : props) {
                                    JsonObject prop = elem.getAsJsonObject();
                                    if (prop.get("name").getAsString().equals("textures")) {
                                        textureValue = prop.get("value").getAsString();
                                        if (prop.has("signature")) {
                                            textureSignature = prop.get("signature").getAsString();
                                        }
                                        break;
                                    }
                                }
                            }

                            return new SessionResult(true, mojangUuid, name, textureValue, textureSignature);
                        } catch (Exception e) {
                            plugin.getLogger().log(Level.SEVERE, "Error parsing hasJoined payload for: " + username, e);
                        }
                    }
                    return SessionResult.failed();
                }).exceptionally(ex -> {
                    plugin.getLogger().log(Level.SEVERE, "Exception contacting sessionserver.mojang.com for " + username, ex);
                    return SessionResult.failed();
                });
    }

    private static UUID parseUndashedUuid(String undashed) {
        if (undashed == null || undashed.length() != 32) {
            throw new IllegalArgumentException("Invalid undashed UUID: " + undashed);
        }
        String formatted = undashed.substring(0, 8) + "-" +
                undashed.substring(8, 12) + "-" +
                undashed.substring(12, 16) + "-" +
                undashed.substring(16, 20) + "-" +
                undashed.substring(20, 32);
        return UUID.fromString(formatted);
    }
}

package net.mappleproject.mappleauth.mojang;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.database.MojangCacheRepository;
import net.mappleproject.mappleauth.util.PluginExecutors;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;

public class MojangService {

    static {
        // Paksa JVM untuk memprioritaskan rute IPv4 guna mencegah request hang pada AAAA record
        System.setProperty("java.net.preferIPv4Addresses", "true");
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private final MappleAuth plugin;
    private final MojangCacheRepository cacheRepository;
    private final HttpClient httpClient;
    private final long cacheDurationMillis;

    public record SessionResult(boolean verified, UUID onlineUuid, String exactName, String texturesValue, String texturesSignature) {
        public static SessionResult failed() {
            return new SessionResult(false, null, null, null, null);
        }
    }

    public MojangService(MappleAuth plugin, MojangCacheRepository cacheRepository) {
        this.plugin = plugin;
        this.cacheRepository = cacheRepository;
        this.httpClient = HttpClient.newBuilder()
                .executor(PluginExecutors.safeDbExecutor(plugin))
                .connectTimeout(Duration.ofSeconds(3))
                .build();
        int cacheHours = plugin.getConfig().getInt("settings.mojang-cache-hours", 24);
        this.cacheDurationMillis = Duration.ofHours(cacheHours).toMillis();
    }

    /**
     * Memeriksa apakah username terdaftar di database resmi Mojang (Official Account).
     * Menggunakan Mojang API resmi dengan fallback ke PlayerDB jika terjadi timeout/limit.
     */
    public CompletableFuture<Boolean> isOfficialUsername(String username) {
        return cacheRepository.getCached(username, cacheDurationMillis).thenCompose(optCached -> {
            if (optCached.isPresent()) {
                return CompletableFuture.completedFuture(optCached.get().isOfficial());
            }

            // 1. Tembak Mojang Profile API resmi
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
                                cacheRepository.cacheResult(username, true, mojangUuid);
                                return CompletableFuture.completedFuture(true);
                            } catch (Exception e) {
                                plugin.getLogger().log(Level.WARNING, "Failed parsing Mojang profile response for: " + username, e);
                                return CompletableFuture.completedFuture(false);
                            }
                        } else if (statusCode == 404 || statusCode == 204) {
                            cacheRepository.cacheResult(username, false, null);
                            return CompletableFuture.completedFuture(false);
                        } else {
                            // Fallback jika Mojang API error (misal rate limit HTTP 429)
                            return checkFallbackApi(username);
                        }
                    }).exceptionallyCompose(ex -> {
                        plugin.getLogger().log(Level.WARNING, "Primary Mojang API timed out or failed for " + username + " (" + ex.getMessage() + "), trying fallback...");
                        return checkFallbackApi(username);
                    });
        });
    }

    /**
     * @deprecated Gunakan {@link #isOfficialUsername(String)}
     */
    @Deprecated
    public CompletableFuture<Boolean> isPremiumUsername(String username) {
        return isOfficialUsername(username);
    }

    /**
     * Fallback lookup menggunakan PlayerDB jika api.mojang.com bermasalah
     */
    private CompletableFuture<Boolean> checkFallbackApi(String username) {
        String fallbackUrl = "https://playerdb.co/api/player/minecraft/" + username;
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(fallbackUrl))
                .timeout(Duration.ofSeconds(3))
                .header("User-Agent", "MappleAuth-Auth/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenApply(response -> {
                    if (response.statusCode() == 200) {
                        try {
                            JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                            boolean success = json.has("success") && json.get("success").getAsBoolean();
                            if (success && json.has("data")) {
                                JsonObject player = json.getAsJsonObject("data").getAsJsonObject("player");
                                String rawId = player.get("raw_id").getAsString();
                                UUID mojangUuid = parseUndashedUuid(rawId);
                                cacheRepository.cacheResult(username, true, mojangUuid);
                                plugin.debug("Fallback API confirmed " + username + " as OFFICIAL.");
                                return true;
                            }
                        } catch (Exception e) {
                            plugin.getLogger().warning("Error parsing fallback API for: " + username);
                        }
                    }
                    cacheRepository.cacheResult(username, false, null);
                    return false;
                }).exceptionally(ex -> {
                    plugin.getLogger().warning("Both Mojang and Fallback APIs failed for " + username + ": " + ex.getMessage());
                    return false;
                });
    }

    /**
     * Mendapatkan UUID resmi Mojang jika username terdaftar sebagai akun Official.
     */
    public CompletableFuture<Optional<UUID>> getOfficialUuid(String username) {
        return cacheRepository.getCached(username, cacheDurationMillis).thenCompose(optCached -> {
            if (optCached.isPresent()) {
                if (optCached.get().isOfficial()) {
                    return CompletableFuture.completedFuture(Optional.ofNullable(optCached.get().mojangUuid()));
                } else {
                    return CompletableFuture.completedFuture(Optional.empty());
                }
            }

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
                                cacheRepository.cacheResult(username, true, mojangUuid);
                                return CompletableFuture.completedFuture(Optional.of(mojangUuid));
                            } catch (Exception e) {
                                plugin.getLogger().log(Level.WARNING, "Failed parsing Mojang profile response for: " + username, e);
                                return CompletableFuture.completedFuture(Optional.empty());
                            }
                        } else if (statusCode == 404 || statusCode == 204) {
                            cacheRepository.cacheResult(username, false, null);
                            return CompletableFuture.completedFuture(Optional.empty());
                        } else {
                            return checkFallbackUuidApi(username);
                        }
                    }).exceptionallyCompose(ex -> {
                        plugin.getLogger().log(Level.WARNING, "Primary Mojang API timed out for " + username + ", trying fallback...");
                        return checkFallbackUuidApi(username);
                    });
        });
    }

    /**
     * @deprecated Gunakan {@link #getOfficialUuid(String)}
     */
    @Deprecated
    public CompletableFuture<Optional<UUID>> getMojangUuid(String username) {
        return getOfficialUuid(username);
    }

    private CompletableFuture<Optional<UUID>> checkFallbackUuidApi(String username) {
        String fallbackUrl = "https://playerdb.co/api/player/minecraft/" + username;
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(fallbackUrl))
                .timeout(Duration.ofSeconds(3))
                .header("User-Agent", "MappleAuth-Auth/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .thenApply(response -> {
                    if (response.statusCode() == 200) {
                        try {
                            JsonObject json = JsonParser.parseString(response.body()).getAsJsonObject();
                            boolean success = json.has("success") && json.get("success").getAsBoolean();
                            if (success && json.has("data")) {
                                JsonObject player = json.getAsJsonObject("data").getAsJsonObject("player");
                                String rawId = player.get("raw_id").getAsString();
                                UUID mojangUuid = parseUndashedUuid(rawId);
                                cacheRepository.cacheResult(username, true, mojangUuid);
                                return Optional.of(mojangUuid);
                            }
                        } catch (Exception e) {
                            plugin.getLogger().warning("Error parsing fallback API for: " + username);
                        }
                    }
                    cacheRepository.cacheResult(username, false, null);
                    return Optional.<UUID>empty();
                }).exceptionally(ex -> Optional.<UUID>empty());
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

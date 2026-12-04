package net.mappleproject.mappleauth.service;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.database.AltRepository;
import net.mappleproject.mappleauth.database.AltRepository.AltRecord;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.sql.Timestamp;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

public class AltDetectionService {

    public record AltAccountEntry(
            UUID uuid,
            String username,
            AccountType accountType,
            boolean isOfficialLocked,
            String bedrockXuid,
            String matchedIp,
            Timestamp lastSeen,
            boolean isOnline,
            boolean isSjbPair
    ) {}

    public record AltReport(
            UUID targetUuid,
            String targetUsername,
            String currentIp,
            List<AltAccountEntry> alts
    ) {}

    private record CachedReport(
            AltReport report,
            long cachedAt
    ) {
        public boolean isExpired() {
            return (System.currentTimeMillis() - cachedAt) > (5 * 60 * 1000L); // 5 menit
        }
    }

    private final MappleAuth plugin;
    private final AltRepository altRepository;
    private final ConcurrentHashMap<String, Set<UUID>> onlineIpMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, CachedReport> reportCache = new ConcurrentHashMap<>();
    private final Set<UUID> alertedPlayers = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private final Set<String> exemptCache = ConcurrentHashMap.newKeySet();
    private volatile boolean exemptionsLoaded = false;

    public AltDetectionService(MappleAuth plugin, AltRepository altRepository) {
        this.plugin = plugin;
        this.altRepository = altRepository;
        loadExemptions();
    }

    public boolean isEnabled() {
        return plugin.getConfig().getBoolean("settings.alts.enabled", true);
    }

    public void loadExemptions() {
        altRepository.getExemptions().thenAccept(list -> {
            Set<String> loaded = new HashSet<>();
            for (AltRepository.AltExemption ex : list) {
                loaded.add(ex.targetValue().toLowerCase().trim());
            }
            exemptCache.retainAll(loaded);
            exemptCache.addAll(loaded);
            exemptionsLoaded = true;
            plugin.debug("[AltDetection] Loaded " + exemptCache.size() + " alt exemption(s) into memory cache.");
        });
    }

    public static boolean matchesExemption(Set<String> exemptSet, UUID uuid, String username, String ip) {
        if (exemptSet == null || exemptSet.isEmpty()) return false;
        if (uuid != null && exemptSet.contains(uuid.toString().toLowerCase())) return true;
        if (username != null && exemptSet.contains(username.toLowerCase())) return true;
        if (ip != null && exemptSet.contains(ip.trim().toLowerCase())) return true;
        return false;
    }

    public boolean isExemptCached(UUID uuid, String username, String ip) {
        return matchesExemption(exemptCache, uuid, username, ip);
    }

    public CompletableFuture<Boolean> addExemption(String targetType, String targetValue, String reason, String exemptedBy) {
        return altRepository.addExemption(targetType, targetValue, reason, exemptedBy).thenApply(success -> {
            if (success) {
                exemptCache.add(targetValue.toLowerCase().trim());
            }
            return success;
        });
    }

    public CompletableFuture<Boolean> removeExemption(String targetValue) {
        return altRepository.removeExemption(targetValue).thenApply(success -> {
            if (success) {
                exemptCache.remove(targetValue.toLowerCase().trim());
            }
            return success;
        });
    }

    public void reload() {
        reportCache.clear();
        loadExemptions();
    }

    /**
     * Lightweight pre-auth limbo tracking: enforces strict concurrent IP limits in memory only
     * without writing unauthenticated bot UUIDs to alt history or running expensive SQL alt scans.
     */
    public void trackLimboPreAuth(Player player, String ip) {
        if (!isEnabled() || player == null || ip == null || ip.trim().isEmpty()) return;
        String cleanIp = ip.trim();
        UUID uuid = player.getUniqueId();

        onlineIpMap.computeIfAbsent(cleanIp, k -> Collections.newSetFromMap(new ConcurrentHashMap<>())).add(uuid);

        if (exemptionsLoaded) {
            if (isExemptCached(uuid, player.getName(), cleanIp)) return;
            checkConcurrentLimit(player, cleanIp);
        } else {
            altRepository.isExempt(uuid, player.getName(), cleanIp).thenAccept(isExempt -> {
                if (isExempt) return;
                checkConcurrentLimit(player, cleanIp);
            });
        }
    }

    public void trackJoin(Player player, String ip) {
        if (!isEnabled() || player == null || ip == null || ip.trim().isEmpty()) return;
        String cleanIp = ip.trim();
        UUID uuid = player.getUniqueId();

        // 1. Update in-memory active IP map
        onlineIpMap.computeIfAbsent(cleanIp, k -> Collections.newSetFromMap(new ConcurrentHashMap<>())).add(uuid);

        // 2. Async record IP history to database
        altRepository.recordLogin(uuid, cleanIp);

        // 3. Concurrent & Registered limits check (with in-memory exemption cache & startup fallback)
        if (exemptionsLoaded) {
            if (isExemptCached(uuid, player.getName(), cleanIp)) return;
            processAltChecks(player, uuid, cleanIp);
        } else {
            altRepository.isExempt(uuid, player.getName(), cleanIp).thenAccept(isExempt -> {
                if (isExempt) return;
                processAltChecks(player, uuid, cleanIp);
            });
        }
    }

    private boolean checkConcurrentLimit(Player player, String cleanIp) {
        boolean strictMode = plugin.getConfig().getBoolean("settings.alts.strict-mode", false);
        int maxConcurrent = plugin.getConfig().getInt("settings.alts.max-concurrent-per-ip", 2);

        if (strictMode && maxConcurrent > 0) {
            Set<UUID> currentOnline = onlineIpMap.get(cleanIp);
            if (currentOnline != null && currentOnline.size() > maxConcurrent) {
                SchedulerUtil.runEntity(plugin, player, () -> {
                    String msg = plugin.getConfig().getString("settings.alts.concurrent-kick-message",
                                    "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Maximum simultaneous accounts limit reached from your network ({limit} max).</red>")
                            .replace("{limit}", String.valueOf(maxConcurrent));
                    player.kick(MiniMessage.miniMessage().deserialize(msg));
                });
                return true;
            }
        }
        return false;
    }

    private void processAltChecks(Player player, UUID uuid, String cleanIp) {
        if (checkConcurrentLimit(player, cleanIp)) {
            return;
        }
        boolean strictMode = plugin.getConfig().getBoolean("settings.alts.strict-mode", false);

        // Check max registered limit if strict
        int maxAccounts = plugin.getConfig().getInt("settings.alts.max-accounts-per-ip", 3);
        if (strictMode && maxAccounts > 0) {
            altRepository.countAccountsByIp(cleanIp).thenAccept(count -> {
                if (count > maxAccounts) {
                    boolean exemptOfficial = plugin.getConfig().getBoolean("settings.alts.exempt-official-accounts", true);
                    boolean isOfficial = (uuid.version() == 4);
                    if (exemptOfficial && isOfficial) return;

                    SchedulerUtil.runEntity(plugin, player, () -> {
                        String msg = plugin.getConfig().getString("settings.alts.limit-kick-message",
                                        "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Maximum registered accounts limit reached from your IP ({limit} max).</red>")
                                .replace("{limit}", String.valueOf(maxAccounts));
                        player.kick(MiniMessage.miniMessage().deserialize(msg));
                    });
                }
            });
        }

        // 4. Staff alert on join
        boolean alertStaff = plugin.getConfig().getBoolean("settings.alts.alert-staff-on-join", true);
        int threshold = plugin.getConfig().getInt("settings.alts.alert-threshold", 2);
        if (alertStaff && alertedPlayers.add(uuid)) {
            scanAlts(uuid, player.getName(), cleanIp).thenAccept(report -> {
                long nonSjbAlts = report.alts().stream().filter(a -> !a.isSjbPair()).count();
                if (nonSjbAlts >= threshold) {
                    broadcastStaffAlert(player, report);
                }
            });
        }
    }

    public void trackQuit(Player player) {
        if (player == null) return;
        UUID uuid = player.getUniqueId();
        alertedPlayers.remove(uuid);
        reportCache.remove(uuid);
        for (Set<UUID> set : onlineIpMap.values()) {
            set.remove(uuid);
        }
    }

    public CompletableFuture<AltReport> scanAlts(UUID targetUuid) {
        Player online = Bukkit.getPlayer(targetUuid);
        String name = online != null ? online.getName() : targetUuid.toString();
        String ip = (online != null && online.getAddress() != null) ? online.getAddress().getAddress().getHostAddress() : null;
        return scanAlts(targetUuid, name, ip);
    }

    public CompletableFuture<AltReport> scanAlts(UUID targetUuid, String targetUsername, String currentIp) {
        CachedReport cached = reportCache.get(targetUuid);
        if (cached != null && !cached.isExpired()) {
            return CompletableFuture.completedFuture(cached.report());
        }

        return altRepository.findAltsByUuid(targetUuid).thenApply(records -> {
            List<AltAccountEntry> entries = buildEntries(targetUuid, records);
            AltReport report = new AltReport(targetUuid, targetUsername, currentIp, entries);
            reportCache.put(targetUuid, new CachedReport(report, System.currentTimeMillis()));
            return report;
        });
    }

    public CompletableFuture<List<AltAccountEntry>> scanAltsByIp(String ip) {
        return altRepository.findAccountsByIp(ip).thenApply(records -> buildEntries(null, records));
    }

    private List<AltAccountEntry> buildEntries(UUID targetUuid, List<AltRecord> records) {
        List<AltAccountEntry> list = new ArrayList<>();
        for (AltRecord r : records) {
            boolean isOnline = Bukkit.getPlayer(r.uuid()) != null;
            boolean isSjbPair = false;

            if (plugin.getBedrockSyncService() != null && targetUuid != null) {
                // Check if this alt is the SJB linked partner of target
                Optional<BedrockLink> linkByJava = plugin.getBedrockSyncService().getCachedLinkByJavaUuid(targetUuid);
                if (linkByJava.isPresent()) {
                    BedrockLink link = linkByJava.get();
                    if ((r.bedrockXuid() != null && link.bedrockXuid().equalsIgnoreCase(r.bedrockXuid()))
                            || link.bedrockName().equalsIgnoreCase(r.username())) {
                        isSjbPair = true;
                    }
                }
                if (r.bedrockXuid() != null) {
                    Optional<BedrockLink> linkByTargetXuid = plugin.getBedrockSyncService().getCachedLinkByXuid(r.bedrockXuid());
                    if (linkByTargetXuid.isPresent() && linkByTargetXuid.get().javaUuid().equals(targetUuid)) {
                        isSjbPair = true;
                    }
                }
            }

            list.add(new AltAccountEntry(
                    r.uuid(),
                    r.username(),
                    r.accountType(),
                    r.isOfficialLocked(),
                    r.bedrockXuid(),
                    r.matchedIp(),
                    r.lastSeen(),
                    isOnline,
                    isSjbPair
            ));
        }
        return list;
    }

    private void broadcastStaffAlert(Player player, AltReport report) {
        List<String> altNames = new ArrayList<>();
        for (AltAccountEntry alt : report.alts()) {
            if (alt.isSjbPair()) continue; // Skip SJB pair from suspicion
            String format = alt.isOnline() ? "<green>" + alt.username() + "</green>" : "<gray>" + alt.username() + "</gray>";
            altNames.add(format);
            if (altNames.size() >= 5) break;
        }

        String alertMsg = "<dark_gray>[</dark_gray><gradient:#f5af19:#e17055><b>MappleAuth</b></gradient><dark_gray>]</dark_gray> " +
                "<gold><b>[Alt Alert]</b></gold> <yellow>" + player.getName() + "</yellow> joined with <aqua>" +
                altNames.size() + "+</aqua> associated accounts: " + String.join("<dark_gray>, </dark_gray>", altNames);

        var alertComponent = MiniMessage.miniMessage().deserialize(alertMsg);
        for (Player staff : Bukkit.getOnlinePlayers()) {
            if (staff.hasPermission("mappleauth.admin.notify") || staff.isOp()) {
                SchedulerUtil.runEntity(plugin, staff, () -> staff.sendMessage(alertComponent));
            }
        }
        plugin.getLogger().info("[Alt Alert] " + player.getName() + " joined with " + report.alts().size() + " associated accounts.");
    }

    public int getOnlineCountOnIp(String ip) {
        if (ip == null) return 0;
        Set<UUID> set = onlineIpMap.get(ip.trim());
        return set != null ? set.size() : 0;
    }

    public void clearCache() {
        reportCache.clear();
    }
}

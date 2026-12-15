package net.mappleproject.mappleauth.common.proxy;

import net.mappleproject.mappleauth.common.platform.PlatformAdapter;
import net.mappleproject.mappleauth.common.platform.PlatformCommandSender;
import net.mappleproject.mappleauth.common.platform.PlatformPlayer;
import net.mappleproject.mappleauth.database.AltRepository;
import net.mappleproject.mappleauth.database.AuthRepository;
import net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink;
import net.mappleproject.mappleauth.floodgate.FloodgateService;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.service.ActivityLogService;
import net.mappleproject.mappleauth.service.AltDetectionService;
import net.mappleproject.mappleauth.service.AuthService;
import net.mappleproject.mappleauth.service.BedrockSyncService;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import org.mindrot.jbcrypt.BCrypt;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Shared command processor for member and admin commands on Velocity and BungeeCord proxies.
 */
public class ProxyCommandProcessor {

    private final PlatformAdapter plugin;
    private final AuthRepository authRepository;
    private final AltRepository altRepository;
    private final AuthService authService;
    private final FloodgateService floodgateService;
    private final BedrockSyncService bedrockSyncService;
    private final AltDetectionService altDetectionService;
    private final ProxySessionManager sessionManager;
    private final Runnable onReloadCallback;
    private volatile ActivityLogService activityLogService;

    public void setActivityLogService(ActivityLogService activityLogService) {
        this.activityLogService = activityLogService;
    }

    public ProxyCommandProcessor(
            PlatformAdapter plugin,
            AuthRepository authRepository,
            AltRepository altRepository,
            AuthService authService,
            FloodgateService floodgateService,
            BedrockSyncService bedrockSyncService,
            AltDetectionService altDetectionService,
            ProxySessionManager sessionManager,
            Runnable onReloadCallback
    ) {
        this.plugin = plugin;
        this.authRepository = authRepository;
        this.altRepository = altRepository;
        this.authService = authService;
        this.floodgateService = floodgateService;
        this.bedrockSyncService = bedrockSyncService;
        this.altDetectionService = altDetectionService;
        this.sessionManager = sessionManager;
        this.onReloadCallback = onReloadCallback;
    }

    private static final java.util.Set<String> ADMIN_SUBCOMMANDS = java.util.Set.of(
            "reload", "info", "log", "logs", "setpassword", "unregister", "lock", "unlock",
            "forcelink", "unlink", "alts", "checkip", "exemptalt"
    );

    public void executeMemberCommand(PlatformCommandSender sender, String rawCmdName, String[] args) {
        String cmdName = rawCmdName.toLowerCase(Locale.ROOT);
        boolean isRootMauth = cmdName.equals("mappleauth") || cmdName.equals("mauth");

        if (isRootMauth) {
            if (!(sender instanceof PlatformPlayer)) {
                if (args.length == 0 || args[0].equalsIgnoreCase("help")) {
                    executeAdminCommand(sender, new String[0]);
                    return;
                }
                String sub = args[0].toLowerCase(Locale.ROOT);
                if (sub.equals("profile") || ADMIN_SUBCOMMANDS.contains(sub)) {
                    executeAdminCommand(sender, args);
                    return;
                }
                ChatUI.sendError(sender, "This command can only be executed by players in-game!");
                return;
            }
            if (args.length >= 1) {
                String sub = args[0].toLowerCase(Locale.ROOT);
                if (ADMIN_SUBCOMMANDS.contains(sub) || (sub.equals("profile") && args.length >= 2)) {
                    executeAdminCommand(sender, args);
                    return;
                }
            }
        }

        if (!(sender instanceof PlatformPlayer player)) {
            ChatUI.sendError(sender, "This command can only be executed by players in-game!");
            return;
        }
        if (sessionManager.isLockdownMode()) {
            ChatUI.sendError(player, "The authentication service is temporarily unavailable. Please contact an administrator.");
            return;
        }
        if (cmdName.equals("login") || cmdName.equals("l")) {
            if (!hasPlayerPerm(player, "mappleauth.player.login")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 1) {
                ChatUI.sendError(player, "Usage: /login <password>");
                return;
            }
            authService.login(player, args[0]);
            return;
        }

        if (cmdName.equals("register") || cmdName.equals("reg")) {
            if (!hasPlayerPerm(player, "mappleauth.player.register")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 2) {
                ChatUI.sendError(player, "Usage: /register <password> <confirmPassword>");
                return;
            }
            authService.register(player, args[0], args[1]);
            return;
        }

        if (cmdName.equals("logout")) {
            if (!hasPlayerPerm(player, "mappleauth.player.logout")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            authService.logout(player);
            return;
        }

        if (cmdName.equals("changepassword") || cmdName.equals("changepw")) {
            if (!hasPlayerPerm(player, "mappleauth.player.changepassword")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            if (args.length < 2) {
                ChatUI.sendError(player, "Usage: /changepassword <oldPassword> <newPassword>");
                return;
            }
            authService.changePassword(player, args[0], args[1]);
            return;
        }

        if (cmdName.equals("sync")) {
            if (!hasPlayerPerm(player, "mappleauth.player.sync")) {
                ChatUI.sendError(player, "You do not have permission to use this command!");
                return;
            }
            handleSync(player, args);
            return;
        }

        if (args.length == 0) {
            sendMemberHelp(player);
            return;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "login" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.login")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(player, "Usage: /mauth login <password>");
                    return;
                }
                authService.login(player, args[1]);
            }
            case "register" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.register")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(player, "Usage: /mauth register <password> <confirmPassword>");
                    return;
                }
                authService.register(player, args[1], args[2]);
            }
            case "logout" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.logout")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                authService.logout(player);
            }
            case "changepassword", "changepw" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.changepassword")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(player, "Usage: /mauth changepassword <oldPassword> <newPassword>");
                    return;
                }
                authService.changePassword(player, args[1], args[2]);
            }
            case "profile" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.profile")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                handleProfile(player);
            }
            case "sync" -> {
                if (!hasPlayerPerm(player, "mappleauth.player.sync")) {
                    ChatUI.sendError(player, "You do not have permission to use this command!");
                    return;
                }
                String[] syncArgs = args.length > 1 ? Arrays.copyOfRange(args, 1, args.length) : new String[0];
                handleSync(player, syncArgs);
            }
            default -> sendMemberHelp(player);
        }
    }

    public List<String> suggestMemberCommand(String rawCmdName, String[] args) {
        List<String> completions = new ArrayList<>();
        String cmdName = rawCmdName.toLowerCase(Locale.ROOT);
        if (cmdName.equals("mappleauth") || cmdName.equals("mauth")) {
            if (args.length <= 1) {
                completions.addAll(List.of("login", "register", "logout", "changepassword", "profile", "sync"));
            }
        } else if (cmdName.equals("sync") && args.length <= 1) {
            completions.add("unlink");
        }
        return completions;
    }

    public void executeAdminCommand(PlatformCommandSender sender, String[] args) {
        if (args.length == 0) {
            if (!canUseAdminCommand(sender)) {
                ChatUI.sendError(sender, "You do not have permission to use this administrator command!");
                return;
            }
            sendAdminHelp(sender);
            return;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        if (sessionManager.isLockdownMode() && !sub.equals("reload")) {
            ChatUI.sendError(sender, "Authentication database is currently in lockdown. Fix config.yml and restart the proxy (or check console logs).");
            return;
        }

        switch (sub) {
            case "reload" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.reload")) {
                    ChatUI.sendError(sender, "You do not have permission to reload configuration!");
                    return;
                }
                plugin.getConfig().reload();
                sessionManager.reload();
                if (altDetectionService != null) {
                    altDetectionService.reload();
                }
                if (bedrockSyncService != null) {
                    bedrockSyncService.loadCache();
                }
                if (onReloadCallback != null) {
                    onReloadCallback.run();
                }
                if (activityLogService != null) {
                    activityLogService.reload();
                    activityLogService.logAdmin(sender, ActivityEventType.ADMIN_RELOAD, null, "SYSTEM", "Proxy config reloaded");
                }
                ChatUI.sendSuccess(sender, "MappleAuth proxy configuration & caches successfully reloaded!");
            }
            case "log", "logs" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.log") && !hasAdminPerm(sender, "mappleauth.admin.logs")) {
                    ChatUI.sendError(sender, "You do not have permission to view MappleAuth activity logs!");
                    return;
                }
                handleAdminLogs(sender, Arrays.copyOfRange(args, 1, args.length));
            }
            case "info", "profile" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.info") && !hasAdminPerm(sender, "mappleauth.admin.profile")) {
                    ChatUI.sendError(sender, "You do not have permission to view account profile information!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin " + sub + " <username|UUID>");
                    return;
                }
                handleAdminInfo(sender, args[1]);
            }
            case "setpassword" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.setpassword")) {
                    ChatUI.sendError(sender, "You do not have permission to change account passwords!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin setpassword <player> <newPassword>");
                    return;
                }
                handleAdminSetPassword(sender, args[1], args[2]);
            }
            case "unregister" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.unregister")) {
                    ChatUI.sendError(sender, "You do not have permission to delete accounts!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin unregister <player>");
                    return;
                }
                handleAdminUnregister(sender, args[1]);
            }
            case "lock" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.lock")) {
                    ChatUI.sendError(sender, "You do not have permission to modify official account status!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin lock <player>");
                    return;
                }
                handleAdminLock(sender, args[1], true);
            }
            case "unlock" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.unlock")) {
                    ChatUI.sendError(sender, "You do not have permission to modify official account status!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin unlock <player>");
                    return;
                }
                handleAdminLock(sender, args[1], false);
            }
            case "forcelink" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.forcelink")) {
                    ChatUI.sendError(sender, "You do not have permission to force link Bedrock accounts!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin forcelink <javaPlayer> <bedrockXuid> [gamertag]");
                    return;
                }
                String tag = args.length >= 4 ? args[3] : "Bedrock_" + args[2];
                handleAdminForceLink(sender, args[1], args[2], tag);
            }
            case "unlink" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.unlink")) {
                    ChatUI.sendError(sender, "You do not have permission to unlink accounts!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin unlink <javaPlayer>");
                    return;
                }
                handleAdminUnlink(sender, args[1]);
            }
            case "alts" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.alts")) {
                    ChatUI.sendError(sender, "You do not have permission to inspect alt accounts!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin alts <player|uuid>");
                    return;
                }
                handleAdminAlts(sender, args[1]);
            }
            case "checkip" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.checkip")) {
                    ChatUI.sendError(sender, "You do not have permission to check IP addresses!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin checkip <ipAddress>");
                    return;
                }
                handleAdminCheckIp(sender, args[1]);
            }
            case "exemptalt" -> {
                if (!hasAdminPerm(sender, "mappleauth.admin.exemptalt")) {
                    ChatUI.sendError(sender, "You do not have permission to manage alt exemptions!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt <add|remove|list> [target] [reason]");
                    return;
                }
                handleAdminExemptAlt(sender, args);
            }
            default -> sendAdminHelp(sender);
        }
    }

    public boolean canUseAdminCommand(PlatformCommandSender sender) {
        return sender.hasPermission("mappleauth.admin.*")
                || sender.hasPermission("mappleauth.admin.reload")
                || sender.hasPermission("mappleauth.admin.log")
                || sender.hasPermission("mappleauth.admin.logs")
                || sender.hasPermission("mappleauth.admin.info")
                || sender.hasPermission("mappleauth.admin.profile")
                || sender.hasPermission("mappleauth.admin.alts")
                || sender.hasPermission("mappleauth.admin.checkip")
                || sender.hasPermission("mappleauth.admin.exemptalt")
                || sender.hasPermission("mappleauth.admin.setpassword")
                || sender.hasPermission("mappleauth.admin.unregister")
                || sender.hasPermission("mappleauth.admin.lock")
                || sender.hasPermission("mappleauth.admin.unlock")
                || sender.hasPermission("mappleauth.admin.forcelink")
                || sender.hasPermission("mappleauth.admin.unlink");
    }

    public List<String> suggestAdminCommand(PlatformCommandSender sender, String[] args) {
        List<String> completions = new ArrayList<>();
        if (!canUseAdminCommand(sender)) {
            return completions;
        }
        if (args.length <= 1) {
            if (hasAdminPerm(sender, "mappleauth.admin.log") || hasAdminPerm(sender, "mappleauth.admin.logs")) {
                completions.add("log");
            }
            if (hasAdminPerm(sender, "mappleauth.admin.info") || hasAdminPerm(sender, "mappleauth.admin.profile")) {
                completions.add("info");
                completions.add("profile");
            }
            if (hasAdminPerm(sender, "mappleauth.admin.alts")) completions.add("alts");
            if (hasAdminPerm(sender, "mappleauth.admin.checkip")) completions.add("checkip");
            if (hasAdminPerm(sender, "mappleauth.admin.exemptalt")) completions.add("exemptalt");
            if (hasAdminPerm(sender, "mappleauth.admin.setpassword")) completions.add("setpassword");
            if (hasAdminPerm(sender, "mappleauth.admin.unregister")) completions.add("unregister");
            if (hasAdminPerm(sender, "mappleauth.admin.lock")) completions.add("lock");
            if (hasAdminPerm(sender, "mappleauth.admin.unlock")) completions.add("unlock");
            if (hasAdminPerm(sender, "mappleauth.admin.forcelink")) completions.add("forcelink");
            if (hasAdminPerm(sender, "mappleauth.admin.unlink")) completions.add("unlink");
            if (sender.hasPermission("mappleauth.admin.reload")) {
                completions.add("reload");
            }
        } else if (args.length == 2) {
            if ("exemptalt".equalsIgnoreCase(args[0])) {
                if (hasAdminPerm(sender, "mappleauth.admin.exemptalt")) {
                    completions.addAll(List.of("add", "remove", "list"));
                }
            } else if ("log".equalsIgnoreCase(args[0]) || "logs".equalsIgnoreCase(args[0])) {
                if (hasAdminPerm(sender, "mappleauth.admin.log") || hasAdminPerm(sender, "mappleauth.admin.logs")) {
                    completions.add("all");
                    for (PlatformPlayer p : plugin.getOnlinePlayers()) {
                        completions.add(p.getName());
                    }
                }
            } else {
                for (PlatformPlayer p : plugin.getOnlinePlayers()) {
                    completions.add(p.getName());
                }
            }
        } else if (args.length >= 3 && args.length <= 7
                && ("log".equalsIgnoreCase(args[0]) || "logs".equalsIgnoreCase(args[0]))) {
            if (hasAdminPerm(sender, "mappleauth.admin.log") || hasAdminPerm(sender, "mappleauth.admin.logs")) {
                java.util.Set<String> selected = new java.util.HashSet<>();
                for (int i = 2; i < args.length - 1; i++) {
                    selected.add(args[i].toUpperCase(Locale.ROOT));
                }
                for (String ev : ActivityEventType.allNames()) {
                    if (!selected.contains(ev)) {
                        completions.add(ev);
                    }
                }
            }
        }
        return completions;
    }

    private void handleSync(PlatformPlayer player, String[] args) {
        if (bedrockSyncService == null) {
            ChatUI.sendError(player, "Account synchronization is disabled because Floodgate is not active on this proxy.");
            return;
        }
        if (args.length == 0) {
            bedrockSyncService.showSyncInfo(player);
            return;
        }
        String firstArg = args[0];
        if (firstArg.equalsIgnoreCase("unlink")) {
            bedrockSyncService.unlinkJavaAccount(player);
            return;
        }
        boolean isBedrock = floodgateService.isBedrockPlayer(player.getUniqueId());
        if (isBedrock) {
            if (firstArg.length() == 6 && firstArg.matches("\\d{6}")) {
                bedrockSyncService.confirmBedrockSync(player, firstArg);
            } else {
                bedrockSyncService.initiateBedrockSync(player, firstArg);
            }
        } else {
            if (firstArg.length() == 6 && firstArg.matches("\\d{6}")) {
                bedrockSyncService.confirmJavaSync(player, firstArg);
            } else {
                bedrockSyncService.initiateJavaSync(player, firstArg);
            }
        }
    }

    private void handleProfile(PlatformPlayer player) {
        authRepository.findByUuid(player.getUniqueId()).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(player, "Profile data not found.");
                return;
            }
            AuthPlayer authPlayer = optPlayer.get();
            Optional<BedrockLink> optLink = bedrockSyncService != null
                    ? bedrockSyncService.getCachedLinkByJavaUuid(player.getUniqueId())
                    : Optional.empty();

            ChatUI.sendHeader(player, "MAPPLEAUTH", "YOUR ACCOUNT PROFILE");
            ChatUI.sendItem(player, "Account Name", "<yellow>" + authPlayer.getUsername() + "</yellow>");
            ChatUI.sendItem(player, "Account Type", formatAccountType(authPlayer.getAccountType()));
            ChatUI.sendItem(player, "Registration Status", authPlayer.isRegistered() ? "<green>Registered</green>" : "<red>Not Registered</red>");

            if (authPlayer.getSessionExpiry() != null && authPlayer.isSessionActive(player.getIp())) {
                ChatUI.sendItem(player, "Auto-Login Session", "<green>Active</green>");
            } else {
                ChatUI.sendItem(player, "Auto-Login Session", "<gray>Inactive</gray>");
            }

            if (optLink.isPresent()) {
                ChatUI.sendItem(player, "Bedrock Link", "<green>Linked to " + optLink.get().bedrockName() + "</green>");
            } else {
                ChatUI.sendItem(player, "Bedrock Link", "<gray>Not Linked (/sync)</gray>");
            }

            ChatUI.sendItem(player, "Last Login", "<white>" + (authPlayer.getLastLogin() != null ? authPlayer.getLastLogin().toString() : "-") + "</white>");
            ChatUI.sendFooter(player);
        });
    }

    private void handleAdminInfo(PlatformCommandSender sender, String target) {
        resolveTargetPlayer(target).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player / UUID <yellow>" + target + "</yellow> was not found in the database.");
                return;
            }
            AuthPlayer player = optPlayer.get();
            Optional<BedrockLink> optLink = bedrockSyncService != null
                    ? bedrockSyncService.getCachedLinkByJavaUuid(player.getUuid())
                    : Optional.empty();

            ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "PROFILE: " + player.getUsername());
            ChatUI.sendItem(sender, "UUID", "<yellow>" + player.getUuid() + "</yellow>");
            ChatUI.sendItem(sender, "Account Type", formatAccountType(player.getAccountType()));
            ChatUI.sendItem(sender, "Registration Status", player.isRegistered() ? "<green>Registered</green>" : "<red>Not Registered</red>");
            ChatUI.sendItem(sender, "Bedrock XUID", player.getBedrockXuid() != null ? "<white>" + player.getBedrockXuid() + "</white>" : "<gray>None</gray>");
            if (optLink.isPresent()) {
                ChatUI.sendItem(sender, "Bedrock Link", "<green>Linked to " + optLink.get().bedrockName() + " (" + optLink.get().bedrockXuid() + ")</green>");
            } else {
                ChatUI.sendItem(sender, "Bedrock Link", "<gray>None</gray>");
            }
            ChatUI.sendItem(sender, "Last IP", "<white>" + (player.getLastIp() != null ? player.getLastIp() : "-") + "</white>");
            ChatUI.sendItem(sender, "Last Login", "<white>" + (player.getLastLogin() != null ? player.getLastLogin() : "-") + "</white>");
            ChatUI.sendItem(sender, "Session Expiry", player.getSessionExpiry() != null ? "<white>" + player.getSessionExpiry() + "</white>" : "<gray>Expired / None</gray>");
            ChatUI.sendFooter(sender);
        });
    }

    private void handleAdminLogs(PlatformCommandSender sender, String[] logArgs) {
        if (activityLogService == null) {
            ChatUI.sendError(sender, "Activity logging service is not available.");
            return;
        }
        ActivityLogService.ParsedLogQuery parsed;
        try {
            parsed = ActivityLogService.parseLogQuery(logArgs);
        } catch (IllegalArgumentException ex) {
            ChatUI.sendError(sender, ex.getMessage());
            return;
        }

        activityLogService.queryLogs(parsed).thenAccept(page -> {
            String filterDesc = parsed.events().isEmpty()
                    ? "ALL"
                    : String.join(", ", parsed.events().stream().map(Enum::name).toList());
            ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "ACTIVITY LOGS");
            ChatUI.sendItem(sender, "Filter", "<yellow>" + ChatUI.escapeMiniMessage(parsed.targetToken())
                    + "</yellow> <dark_gray>•</dark_gray> <aqua>" + filterDesc + "</aqua> <dark_gray>•</dark_gray> <white>Page " + page.page() + "</white>");

            if (page.entries().isEmpty()) {
                ChatUI.sendInfo(sender, "No matching activity logs found.");
            } else {
                for (var entry : page.entries()) {
                    ChatUI.sendRawLine(sender, ActivityLogService.formatLogLine(entry));
                }
                if (page.hasNextPage()) {
                    ChatUI.sendInfo(sender, "More entries available. Append <yellow>" + (page.page() + 1) + "</yellow> for the next page.");
                }
            }
            ChatUI.sendFooter(sender);
        });
    }

    private void handleAdminForceLink(PlatformCommandSender sender, String javaPlayer, String bedrockXuid, String bedrockGamertag) {
        if (bedrockSyncService == null) {
            ChatUI.sendError(sender, "SJB synchronization is disabled because Floodgate is not installed.");
            return;
        }
        authRepository.findByUsername(javaPlayer).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Java account <yellow>" + javaPlayer + "</yellow> not found in database!");
                return;
            }
            AuthPlayer player = optPlayer.get();
            bedrockSyncService.forceLink(player.getUuid(), player.getUsername(), bedrockXuid, bedrockGamertag).thenRun(() -> {
                if (activityLogService != null) {
                    activityLogService.logAdmin(sender, ActivityEventType.ADMIN_FORCELINK, player.getUuid(), player.getUsername(), "Bedrock: " + bedrockGamertag);
                }
                ChatUI.sendSuccess(sender, "Successfully linked Java account <yellow>" + player.getUsername() + "</yellow> to Bedrock XUID <gold>" + bedrockXuid + "</gold> <dark_gray>•</dark_gray> " + bedrockGamertag + ".");
            }).exceptionally(ex -> {
                ChatUI.sendError(sender, "Failed to force link accounts: " + ex.getMessage());
                return null;
            });
        });
    }

    private void handleAdminUnlink(PlatformCommandSender sender, String javaPlayer) {
        if (bedrockSyncService == null) {
            ChatUI.sendError(sender, "SJB synchronization is disabled because Floodgate is not installed.");
            return;
        }
        authRepository.findByUsername(javaPlayer).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Java account <yellow>" + javaPlayer + "</yellow> not found in database!");
                return;
            }
            AuthPlayer player = optPlayer.get();
            bedrockSyncService.forceUnlink(player.getUuid()).thenAccept(success -> {
                if (success) {
                    if (activityLogService != null) {
                        activityLogService.logAdmin(sender, ActivityEventType.ADMIN_UNLINK, player.getUuid(), player.getUsername(), "SJB unlinked by admin");
                    }
                    ChatUI.sendSuccess(sender, "Successfully unlinked Bedrock connection for Java account <yellow>" + player.getUsername() + "</yellow>.");
                } else {
                    ChatUI.sendError(sender, "Java account <yellow>" + player.getUsername() + "</yellow> does not have an active Bedrock link.");
                }
            });
        });
    }

    private void handleAdminSetPassword(PlatformCommandSender sender, String target, String newPassword) {
        if (newPassword.length() < 6 || newPassword.length() > 32) {
            ChatUI.sendError(sender, "Password length must be between 6 and 32 characters!");
            return;
        }
        authRepository.findByUsername(target).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> is not registered!");
                return;
            }
            AuthPlayer player = optPlayer.get();
            CompletableFuture.supplyAsync(
                    () -> BCrypt.hashpw(newPassword, BCrypt.gensalt(10)),
                    PluginExecutors.safeBcryptExecutor(plugin)
            ).thenCompose(hash -> authRepository.updatePassword(player.getUuid(), hash))
                    .thenRun(() -> {
                        if (activityLogService != null) {
                            activityLogService.logAdmin(sender, ActivityEventType.ADMIN_SETPASSWORD, player.getUuid(), player.getUsername(), "Password reset by admin");
                        }
                        ChatUI.sendSuccess(sender, "Password for <yellow>" + player.getUsername() + "</yellow> was successfully updated!");
                    });
        });
    }

    private void handleAdminUnregister(PlatformCommandSender sender, String target) {
        authRepository.deleteByUsername(target).thenAccept(success -> {
            if (success) {
                if (activityLogService != null) {
                    UUID targetUuid = plugin.getPlayer(target).map(PlatformPlayer::getUniqueId).orElse(null);
                    activityLogService.logAdmin(sender, ActivityEventType.ADMIN_UNREGISTER, targetUuid, target, "Unregistered by admin");
                }
                ChatUI.sendSuccess(sender, "Account <yellow>" + target + "</yellow> was successfully removed from the database.");
                plugin.getPlayer(target).ifPresent(online -> {
                    if (online.isOnline()) {
                        sessionManager.forceUnauthenticate(online);
                    }
                });
            } else {
                ChatUI.sendError(sender, "Failed to remove account <yellow>" + target + "</yellow> (player may not exist).");
            }
        });
    }

    private void handleAdminLock(PlatformCommandSender sender, String target, boolean lock) {
        authRepository.setOfficialLockedByUsername(target, lock).thenAccept(success -> {
            if (success) {
                if (activityLogService != null) {
                    activityLogService.logAdmin(
                            sender,
                            lock ? ActivityEventType.ADMIN_LOCK : ActivityEventType.ADMIN_UNLOCK,
                            null,
                            target,
                            lock ? "Locked as Official" : "Unlocked Official status"
                    );
                }
                ChatUI.sendSuccess(sender, lock
                        ? "Account <yellow>" + target + "</yellow> has been set to Official Account mode."
                        : "Official account mode for <yellow>" + target + "</yellow> has been unlocked.");
            } else {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> was not found in the database.");
            }
        });
    }

    private void handleAdminAlts(PlatformCommandSender sender, String target) {
        resolveTargetPlayer(target).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> was not found in the database.");
                return;
            }
            AuthPlayer player = optPlayer.get();
            altDetectionService.scanAlts(player.getUuid(), player.getUsername(), player.getLastIp()).thenAccept(report -> {
                ChatUI.sendHeader(sender, "MAPPLEAUTH", "ALT ACCOUNTS: " + player.getUsername());
                ChatUI.sendItem(sender, "Target Player", "<yellow>" + player.getUsername() + "</yellow> <dark_gray>•</dark_gray> " + formatAccountType(player.getAccountType()));
                ChatUI.sendItem(sender, "Last Recorded IP", "<white>" + (player.getLastIp() != null ? player.getLastIp() : "Unknown") + "</white>");
                ChatUI.sendItem(sender, "Total Associated Alts", "<gold><b>" + report.alts().size() + "</b></gold>");
                if (report.alts().isEmpty()) {
                    ChatUI.sendInfo(sender, "No associated alt accounts found for this player.");
                } else {
                    int index = 1;
                    for (var alt : report.alts()) {
                        String onlineStatus = alt.isOnline() ? "<green>[ONLINE]</green>" : "<dark_gray>[OFFLINE]</dark_gray>";
                        String pairTag = alt.isSjbPair() ? " <aqua>[SJB LINKED]</aqua>" : "";
                        ChatUI.sendRawLine(sender, "  <color:#ffa502>»</color> <gold>[" + index + "]</gold> <yellow>" + alt.username() + "</yellow> " + onlineStatus + pairTag);
                        ChatUI.sendRawLine(sender, "     <dark_gray>•</dark_gray> <gray>Type:</gray> " + formatAccountType(alt.accountType()) + " <dark_gray>•</dark_gray> <gray>Matched IP:</gray> <white>" + alt.matchedIp() + "</white>");
                        ChatUI.sendRawLine(sender, "     <dark_gray>•</dark_gray> <gray>Last Seen:</gray> <dark_gray>" + alt.lastSeen() + "</dark_gray>");
                        index++;
                    }
                }
                ChatUI.sendFooter(sender);
            });
        });
    }

    private void handleAdminCheckIp(PlatformCommandSender sender, String ip) {
        String cleanIp = ip.trim();
        altDetectionService.scanAltsByIp(cleanIp).thenAccept(entries -> {
            int onlineCount = altDetectionService.getOnlineCountOnIp(cleanIp);
            ChatUI.sendHeader(sender, "MAPPLEAUTH", "IP AUDIT: " + cleanIp);
            ChatUI.sendItem(sender, "IP Address", "<white>" + cleanIp + "</white>");
            ChatUI.sendItem(sender, "Currently Online", "<green><b>" + onlineCount + "</b> player(s)</green>");
            ChatUI.sendItem(sender, "Total Accounts Seen", "<gold><b>" + entries.size() + "</b> account(s)</gold>");
            if (entries.isEmpty()) {
                ChatUI.sendInfo(sender, "No accounts recorded on this IP address.");
            } else {
                int index = 1;
                for (var entry : entries) {
                    String onlineStatus = entry.isOnline() ? "<green>[ONLINE]</green>" : "<dark_gray>[OFFLINE]</dark_gray>";
                    ChatUI.sendRawLine(sender, "  <color:#ffa502>»</color> <gold>[" + index + "]</gold> <yellow>" + entry.username() + "</yellow> " + onlineStatus + " <dark_gray>•</dark_gray> " + formatAccountType(entry.accountType()));
                    ChatUI.sendRawLine(sender, "     <dark_gray>•</dark_gray> <gray>Last Seen:</gray> <dark_gray>" + entry.lastSeen() + "</dark_gray>");
                    index++;
                }
            }
            ChatUI.sendFooter(sender);
        });
    }

    private void handleAdminExemptAlt(PlatformCommandSender sender, String[] args) {
        String action = args[1].toLowerCase(Locale.ROOT);
        switch (action) {
            case "add" -> {
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt add <player|ip> [reason]");
                    return;
                }
                String target = args[2].trim();
                String reason = args.length >= 4 ? String.join(" ", Arrays.copyOfRange(args, 3, args.length)) : "Whitelisted by admin";
                String type = (target.contains(".") || target.contains(":")) ? "IP" : "PLAYER";
                altDetectionService.addExemption(type, target, reason, sender.getName()).thenAccept(success -> {
                    if (success) {
                        if (activityLogService != null) {
                            activityLogService.logAdmin(sender, ActivityEventType.ADMIN_EXEMPT_ADD, null, target, type + ": " + reason);
                        }
                        ChatUI.sendSuccess(sender, "Added alt exemption for <yellow>" + target + "</yellow> <dark_gray>•</dark_gray> " + type + ": " + reason);
                    } else {
                        ChatUI.sendError(sender, "Failed to add alt exemption for <yellow>" + target + "</yellow>.");
                    }
                });
            }
            case "remove", "del" -> {
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt remove <player|ip>");
                    return;
                }
                String target = args[2].trim();
                altDetectionService.removeExemption(target).thenAccept(success -> {
                    if (success) {
                        if (activityLogService != null) {
                            activityLogService.logAdmin(sender, ActivityEventType.ADMIN_EXEMPT_REMOVE, null, target, "Exemption removed");
                        }
                        ChatUI.sendSuccess(sender, "Removed alt exemption for <yellow>" + target + "</yellow>.");
                    } else {
                        ChatUI.sendError(sender, "No exemption found for <yellow>" + target + "</yellow>.");
                    }
                });
            }
            case "list" -> altRepository.getExemptions().thenAccept(list -> {
                ChatUI.sendHeader(sender, "MAPPLEAUTH", "ALT EXEMPTIONS LIST");
                if (list.isEmpty()) {
                    ChatUI.sendInfo(sender, "No active alt exemptions found.");
                } else {
                    for (var ex : list) {
                        ChatUI.sendRawLine(sender, "  <color:#ffa502>»</color> <yellow>" + ex.targetValue() + "</yellow> <dark_gray>(" + ex.targetType() + ")</dark_gray> <gray>- " + ex.reason() + " (by " + ex.exemptedBy() + ")</gray>");
                    }
                }
                ChatUI.sendFooter(sender);
            });
            default -> ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt <add|remove|list> [target] [reason]");
        }
    }

    private CompletableFuture<Optional<AuthPlayer>> resolveTargetPlayer(String target) {
        if (target.matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")) {
            return authRepository.findByUuid(UUID.fromString(target));
        }
        return authRepository.findByUsername(target);
    }

    private static String formatAccountType(AccountType type) {
        return ChatUI.formatAccountType(type);
    }

    private static boolean hasPlayerPerm(PlatformPlayer player, String subPerm) {
        return player.hasPermission("mappleauth.player.*") || player.hasPermission(subPerm);
    }

    private static boolean hasAdminPerm(PlatformCommandSender sender, String subPerm) {
        if ("mappleauth.admin.reload".equals(subPerm)) {
            return sender.hasPermission("mappleauth.admin.reload");
        }
        return sender.hasPermission("mappleauth.admin.*") || sender.hasPermission(subPerm);
    }

    private static void sendMemberHelp(PlatformPlayer player) {
        ChatUI.sendHeader(player, "MAPPLEAUTH", "PLAYER COMMANDS");
        ChatUI.sendItem(player, "/login <password>", "<gray>Log in to your account</gray>");
        ChatUI.sendItem(player, "/register <pw> <pw>", "<gray>Register a new account</gray>");
        ChatUI.sendItem(player, "/logout", "<gray>Log out and end active session</gray>");
        ChatUI.sendItem(player, "/changepassword <old> <new>", "<gray>Change your account password</gray>");
        ChatUI.sendItem(player, "/sync [code|name|unlink]", "<gray>Synchronize Bedrock and Java accounts</gray>");
        ChatUI.sendItem(player, "/mauth profile", "<gray>View your account profile</gray>");
        ChatUI.sendFooter(player);
    }

    private static void sendAdminHelp(PlatformCommandSender sender) {
        ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "ADMINISTRATOR COMMANDS");
        ChatUI.sendItem(sender, "/mauthadmin log <target> [events...]", "<gray>Inspect player & admin activity logs</gray>");
        ChatUI.sendItem(sender, "/mauthadmin profile <user|uuid>", "<gray>View player profile details</gray>");
        ChatUI.sendItem(sender, "/mauthadmin alts <player>", "<gray>Scan all associated alt accounts</gray>");
        ChatUI.sendItem(sender, "/mauthadmin checkip <ip>", "<gray>Audit accounts seen on an IP address</gray>");
        ChatUI.sendItem(sender, "/mauthadmin exemptalt <add|rem|list>", "<gray>Manage alt account exemptions</gray>");
        ChatUI.sendItem(sender, "/mauthadmin setpassword <player> <pw>", "<gray>Reset player account password</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unregister <player>", "<gray>Delete player account from database</gray>");
        ChatUI.sendItem(sender, "/mauthadmin lock <player>", "<gray>Designate account as Official Account</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unlock <player>", "<gray>Unlock official account designation</gray>");
        ChatUI.sendItem(sender, "/mauthadmin forcelink <user> <xuid> [tag]", "<gray>Force link Bedrock identity to Java</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unlink <player>", "<gray>Remove Bedrock link from Java account</gray>");
        ChatUI.sendItem(sender, "/mauthadmin reload", "<gray>Reload plugin configuration</gray>");
        ChatUI.sendFooter(sender);
    }
}

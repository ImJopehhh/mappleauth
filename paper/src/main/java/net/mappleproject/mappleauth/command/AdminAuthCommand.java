package net.mappleproject.mappleauth.command;

import io.papermc.paper.command.brigadier.BasicCommand;
import io.papermc.paper.command.brigadier.CommandSourceStack;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.util.ChatUI;
import net.mappleproject.mappleauth.util.PluginExecutors;
import net.mappleproject.mappleauth.util.SchedulerUtil;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.jetbrains.annotations.NotNull;
import org.mindrot.jbcrypt.BCrypt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class AdminAuthCommand implements BasicCommand {

    private final MappleAuth plugin;

    public AdminAuthCommand(MappleAuth plugin) {
        this.plugin = plugin;
    }

    private boolean hasPermission(CommandSender sender, String subPerm) {
        if (subPerm.equals("mappleauth.admin.reload")) {
            return sender.hasPermission("mappleauth.admin.reload") || sender.isOp();
        }
        return sender.hasPermission("mappleauth.admin.*") || sender.hasPermission(subPerm) || sender.isOp();
    }

    @Override
    public boolean canUse(@NotNull CommandSender sender) {
        return sender.hasPermission("mappleauth.admin.*")
                || sender.hasPermission("mappleauth.admin.reload")
                || sender.isOp();
    }

    @Override
    public void execute(@NotNull CommandSourceStack source, @NotNull String[] args) {
        CommandSender sender = source.getSender();
        if (args.length == 0) {
            if (!sender.hasPermission("mappleauth.admin.*") && !sender.isOp()) {
                ChatUI.sendError(sender, "You do not have permission to use this administrator command!");
                return;
            }
            sendAdminHelp(sender);
            return;
        }

        String sub = args[0].toLowerCase();
        if (plugin.isDatabaseLockdown() && !sub.equals("reload")) {
            ChatUI.sendError(sender, "Authentication database is currently in lockdown. Fix config.yml and restart the server (or check console logs).");
            return;
        }
        if (plugin.isProxyBridgeMode() && !sub.equals("reload")) {
            ChatUI.sendInfo(sender, "This backend runs in Proxy Bridge mode. Execute administration commands on the Proxy.");
            return;
        }
        switch (sub) {
            case "reload" -> {
                if (!hasPermission(sender, "mappleauth.admin.reload")) {
                    ChatUI.sendError(sender, "You do not have permission to reload configuration!");
                    return;
                }
                plugin.reloadConfig();
                if (plugin.getAltDetectionService() != null) {
                    plugin.getAltDetectionService().reload();
                }
                if (plugin.getBedrockSyncService() != null) {
                    plugin.getBedrockSyncService().loadCache();
                }
                ChatUI.sendSuccess(sender, "MappleAuth configuration & caches successfully reloaded!");
            }
            case "info", "profile" -> {
                if (!hasPermission(sender, "mappleauth.admin.info") && !hasPermission(sender, "mappleauth.admin.profile")) {
                    ChatUI.sendError(sender, "You do not have permission to view account profile information!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin " + sub + " <username|UUID>");
                    return;
                }
                handleInfo(sender, args[1]);
            }
            case "setpassword" -> {
                if (!hasPermission(sender, "mappleauth.admin.setpassword")) {
                    ChatUI.sendError(sender, "You do not have permission to change account passwords!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin setpassword <player> <newPassword>");
                    return;
                }
                handleSetPassword(sender, args[1], args[2]);
            }
            case "unregister" -> {
                if (!hasPermission(sender, "mappleauth.admin.unregister")) {
                    ChatUI.sendError(sender, "You do not have permission to delete accounts!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin unregister <player>");
                    return;
                }
                handleUnregister(sender, args[1]);
            }
            case "lock" -> {
                if (!hasPermission(sender, "mappleauth.admin.lock")) {
                    ChatUI.sendError(sender, "You do not have permission to modify official account status!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin lock <player>");
                    return;
                }
                handleLock(sender, args[1], true);
            }
            case "unlock" -> {
                if (!hasPermission(sender, "mappleauth.admin.unlock")) {
                    ChatUI.sendError(sender, "You do not have permission to modify official account status!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin unlock <player>");
                    return;
                }
                handleLock(sender, args[1], false);
            }
            case "forcelink" -> {
                if (!hasPermission(sender, "mappleauth.admin.forcelink")) {
                    ChatUI.sendError(sender, "You do not have permission to force link Bedrock accounts!");
                    return;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin forcelink <javaPlayer> <bedrockXuid> [gamertag]");
                    return;
                }
                String tag = args.length >= 4 ? args[3] : "Bedrock_" + args[2];
                handleForceLink(sender, args[1], args[2], tag);
            }
            case "unlink" -> {
                if (!hasPermission(sender, "mappleauth.admin.unlink")) {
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
                if (!hasPermission(sender, "mappleauth.admin.alts")) {
                    ChatUI.sendError(sender, "You do not have permission to inspect alt accounts!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin alts <player|uuid>");
                    return;
                }
                handleAlts(sender, args[1]);
            }
            case "checkip" -> {
                if (!hasPermission(sender, "mappleauth.admin.checkip")) {
                    ChatUI.sendError(sender, "You do not have permission to check IP addresses!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin checkip <ipAddress>");
                    return;
                }
                handleCheckIp(sender, args[1]);
            }
            case "exemptalt" -> {
                if (!hasPermission(sender, "mappleauth.admin.exemptalt")) {
                    ChatUI.sendError(sender, "You do not have permission to manage alt exemptions!");
                    return;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt <add|remove|list> [target] [reason]");
                    return;
                }
                handleExemptAlt(sender, args);
            }
            default -> sendAdminHelp(sender);
        }
    }

    private void handleInfo(CommandSender sender, String target) {
        CompletableFuture<Optional<AuthPlayer>> future;
        if (target.matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")) {
            try {
                future = plugin.getAuthRepository().findByUuid(UUID.fromString(target));
            } catch (Exception e) {
                future = plugin.getAuthRepository().findByUsername(target);
            }
        } else {
            future = plugin.getAuthRepository().findByUsername(target);
        }

        future.thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player / UUID <yellow>" + target + "</yellow> was not found in the database.");
                return;
            }

            AuthPlayer player = optPlayer.get();
            Optional<net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink> optLink = plugin.getBedrockSyncService() != null ?
                    plugin.getBedrockSyncService().getCachedLinkByJavaUuid(player.getUuid()) : Optional.empty();

            ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "PROFILE: " + player.getUsername());
            ChatUI.sendItem(sender, "UUID", "<yellow>" + player.getUuid() + "</yellow>");
            ChatUI.sendItem(sender, "Account Type", formatAccountType(player.getAccountType()));
            ChatUI.sendItem(sender, "Registration Status", player.isRegistered() ? "<green>Registered</green>" : "<red>Not Registered</red>");
            ChatUI.sendItem(sender, "Bedrock XUID", player.getBedrockXuid() != null ? "<white>" + player.getBedrockXuid() + "</white>" : "<gray>None</gray>");

            if (optLink.isPresent()) {
                net.mappleproject.mappleauth.database.BedrockSyncRepository.BedrockLink link = optLink.get();
                ChatUI.sendItem(sender, "Bedrock Link", "<green>Linked to " + link.bedrockName() + " (" + link.bedrockXuid() + ")</green>");
            } else {
                ChatUI.sendItem(sender, "Bedrock Link", "<gray>None</gray>");
            }

            ChatUI.sendItem(sender, "Last IP", "<white>" + (player.getLastIp() != null ? player.getLastIp() : "-") + "</white>");
            ChatUI.sendItem(sender, "Last Login", "<white>" + (player.getLastLogin() != null ? player.getLastLogin() : "-") + "</white>");
            ChatUI.sendItem(sender, "Session Expiry", player.getSessionExpiry() != null ? "<white>" + player.getSessionExpiry() + "</white>" : "<gray>Expired / None</gray>");
            ChatUI.sendFooter(sender);
        });
    }

    private void handleForceLink(CommandSender sender, String javaPlayer, String bedrockXuid, String bedrockGamertag) {
        if (plugin.getBedrockSyncService() == null) {
            ChatUI.sendError(sender, "SJB synchronization is disabled because Floodgate is not installed.");
            return;
        }

        plugin.getAuthRepository().findByUsername(javaPlayer).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Java account <yellow>" + javaPlayer + "</yellow> not found in database!");
                return;
            }

            AuthPlayer player = optPlayer.get();
            plugin.getBedrockSyncService().forceLink(player.getUuid(), player.getUsername(), bedrockXuid, bedrockGamertag).thenRun(() -> {
                ChatUI.sendSuccess(sender, "Successfully linked Java account <yellow>" + player.getUsername() + "</yellow> to Bedrock XUID <gold>" + bedrockXuid + "</gold> (" + bedrockGamertag + ").");
            }).exceptionally(ex -> {
                ChatUI.sendError(sender, "Failed to force link accounts: " + ex.getMessage());
                return null;
            });
        });
    }

    private void handleAdminUnlink(CommandSender sender, String javaPlayer) {
        if (plugin.getBedrockSyncService() == null) {
            ChatUI.sendError(sender, "SJB synchronization is disabled because Floodgate is not installed.");
            return;
        }

        plugin.getAuthRepository().findByUsername(javaPlayer).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Java account <yellow>" + javaPlayer + "</yellow> not found in database!");
                return;
            }

            AuthPlayer player = optPlayer.get();
            plugin.getBedrockSyncService().forceUnlink(player.getUuid()).thenAccept(success -> {
                if (success) {
                    ChatUI.sendSuccess(sender, "Successfully unlinked Bedrock connection for Java account <yellow>" + player.getUsername() + "</yellow>.");
                } else {
                    ChatUI.sendError(sender, "Java account <yellow>" + player.getUsername() + "</yellow> does not have an active Bedrock link.");
                }
            });
        });
    }

    private void handleSetPassword(CommandSender sender, String target, String newPassword) {
        if (newPassword.length() < 6 || newPassword.length() > 32) {
            ChatUI.sendError(sender, "Password length must be between 6 and 32 characters!");
            return;
        }

        plugin.getAuthRepository().findByUsername(target).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> is not registered!");
                return;
            }

            AuthPlayer player = optPlayer.get();
            CompletableFuture.supplyAsync(
                    () -> BCrypt.hashpw(newPassword, BCrypt.gensalt(10)),
                    PluginExecutors.safeBcryptExecutor(plugin.getPlatformAdapter())
            ).thenCompose(hash -> plugin.getAuthRepository().updatePassword(player.getUuid(), hash))
             .thenRun(() -> ChatUI.sendSuccess(sender, "Password for <yellow>" + player.getUsername() + "</yellow> was successfully updated!"));
        });
    }

    private void handleUnregister(CommandSender sender, String target) {
        plugin.getAuthRepository().deleteByUsername(target).thenAccept(success -> {
            if (success) {
                ChatUI.sendSuccess(sender, "Account <yellow>" + target + "</yellow> was successfully removed from the database.");
                Player online = plugin.getServer().getPlayerExact(target);
                if (online != null && online.isOnline()) {
                    SchedulerUtil.runEntity(plugin, online, () -> {
                        plugin.getLimboManager().putInLimbo(online, false);
                        ChatUI.sendWarning(online, "Your account has been unregistered by an administrator.");
                    });
                }
            } else {
                ChatUI.sendError(sender, "Failed to remove account <yellow>" + target + "</yellow> (player may not exist).");
            }
        });
    }

    private void handleLock(CommandSender sender, String target, boolean lock) {
        plugin.getAuthRepository().setOfficialLockedByUsername(target, lock).thenAccept(success -> {
            if (success) {
                if (lock) {
                    ChatUI.sendSuccess(sender, "Account <yellow>" + target + "</yellow> has been set to Official Account mode.");
                } else {
                    ChatUI.sendSuccess(sender, "Official account mode for <yellow>" + target + "</yellow> has been unlocked.");
                }
            } else {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> was not found in the database.");
            }
        });
    }

    private String formatAccountType(AccountType type) {
        return switch (type) {
            case OFFICIAL -> "<gold><b>OFFICIAL (Microsoft)</b></gold>";
            case BEDROCK -> "<green><b>BEDROCK (Xbox Live)</b></green>";
            case CRACK -> "<yellow><b>CRACK (Offline)</b></yellow>";
        };
    }

    private void handleAlts(CommandSender sender, String target) {
        CompletableFuture<Optional<AuthPlayer>> future;
        if (target.matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")) {
            future = plugin.getAuthRepository().findByUuid(UUID.fromString(target));
        } else {
            future = plugin.getAuthRepository().findByUsername(target);
        }

        future.thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Player <yellow>" + target + "</yellow> was not found in the database.");
                return;
            }

            AuthPlayer player = optPlayer.get();
            plugin.getAltDetectionService().scanAlts(player.getUuid(), player.getUsername(), player.getLastIp()).thenAccept(report -> {
                SchedulerUtil.runSender(plugin, sender, () -> {
                    ChatUI.sendHeader(sender, "MAPPLEAUTH", "ALT ACCOUNTS: " + player.getUsername());
                    ChatUI.sendItem(sender, "Target Player", "<yellow>" + player.getUsername() + "</yellow> (" + formatAccountType(player.getAccountType()) + ")");
                    ChatUI.sendItem(sender, "Last Recorded IP", "<white>" + (player.getLastIp() != null ? player.getLastIp() : "Unknown") + "</white>");
                    ChatUI.sendItem(sender, "Total Associated Alts", "<gold><b>" + report.alts().size() + "</b></gold>");

                    if (report.alts().isEmpty()) {
                        ChatUI.sendInfo(sender, "No associated alt accounts found for this player.");
                    } else {
                        int index = 1;
                        for (var alt : report.alts()) {
                            String onlineStatus = alt.isOnline() ? "<green>[ONLINE]</green>" : "<dark_gray>[OFFLINE]</dark_gray>";
                            String pairTag = alt.isSjbPair() ? " <aqua>[SJB LINKED]</aqua>" : "";
                            String typeStr = formatAccountType(alt.accountType());
                            ChatUI.sendRawLine(sender, "  <color:#ffa502>»</color> <gold>[" + index + "]</gold> <yellow>" + alt.username() + "</yellow> " + onlineStatus + pairTag);
                            ChatUI.sendRawLine(sender, "     <dark_gray>•</dark_gray> <gray>Type:</gray> " + typeStr + " <dark_gray>•</dark_gray> <gray>Matched IP:</gray> <white>" + alt.matchedIp() + "</white>");
                            ChatUI.sendRawLine(sender, "     <dark_gray>•</dark_gray> <gray>Last Seen:</gray> <dark_gray>" + alt.lastSeen() + "</dark_gray>");
                            index++;
                        }
                    }
                    ChatUI.sendFooter(sender);
                });
            });
        });
    }

    private void handleCheckIp(CommandSender sender, String ip) {
        String cleanIp = ip.trim();
        plugin.getAltDetectionService().scanAltsByIp(cleanIp).thenAccept(entries -> {
            int onlineCount = plugin.getAltDetectionService().getOnlineCountOnIp(cleanIp);
            SchedulerUtil.runSender(plugin, sender, () -> {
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
        });
    }

    private void handleExemptAlt(CommandSender sender, String[] args) {
        String action = args[1].toLowerCase();
        switch (action) {
            case "add" -> {
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt add <player|ip> [reason]");
                    return;
                }
                String target = args[2].trim();
                String reason = args.length >= 4 ? String.join(" ", java.util.Arrays.copyOfRange(args, 3, args.length)) : "Whitelisted by admin";
                String type = (target.contains(".") || target.contains(":")) ? "IP" : "PLAYER";
                plugin.getAltDetectionService().addExemption(type, target, reason, sender.getName()).thenAccept(success -> {
                    if (success) {
                        ChatUI.sendSuccess(sender, "Added alt exemption for <yellow>" + target + "</yellow> (" + type + "): " + reason);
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
                plugin.getAltDetectionService().removeExemption(target).thenAccept(success -> {
                    if (success) {
                        ChatUI.sendSuccess(sender, "Removed alt exemption for <yellow>" + target + "</yellow>.");
                    } else {
                        ChatUI.sendError(sender, "No exemption found for <yellow>" + target + "</yellow>.");
                    }
                });
            }
            case "list" -> {
                plugin.getAltRepository().getExemptions().thenAccept(list -> {
                    SchedulerUtil.runSender(plugin, sender, () -> {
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
                });
            }
            default -> ChatUI.sendError(sender, "Usage: /mauthadmin exemptalt <add|remove|list> [target] [reason]");
        }
    }

    private void sendAdminHelp(CommandSender sender) {
        ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "ADMINISTRATOR COMMANDS");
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

    @Override
    public @NotNull Collection<String> suggest(@NotNull CommandSourceStack source, @NotNull String[] args) {
        CommandSender sender = source.getSender();
        List<String> completions = new ArrayList<>();
        if (!canUse(sender)) return completions;

        if (args.length <= 1) {
            completions.add("info");
            completions.add("profile");
            completions.add("alts");
            completions.add("checkip");
            completions.add("exemptalt");
            completions.add("setpassword");
            completions.add("unregister");
            completions.add("lock");
            completions.add("unlock");
            completions.add("forcelink");
            completions.add("unlink");
            if (sender.hasPermission("mappleauth.admin.reload") || sender.isOp()) {
                completions.add("reload");
            }
        } else if (args.length == 2) {
            if (args[0].equalsIgnoreCase("exemptalt")) {
                completions.add("add");
                completions.add("remove");
                completions.add("list");
            } else {
                for (Player p : plugin.getServer().getOnlinePlayers()) {
                    completions.add(p.getName());
                }
            }
        }

        return completions;
    }
}

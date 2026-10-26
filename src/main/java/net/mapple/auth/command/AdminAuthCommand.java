package net.mapple.auth.command;

import net.mapple.auth.MappleAuth;
import net.mapple.auth.model.AccountType;
import net.mapple.auth.model.AuthPlayer;
import net.mapple.auth.util.ChatUI;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;
import org.mindrot.jbcrypt.BCrypt;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

public class AdminAuthCommand implements CommandExecutor, TabCompleter {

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
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length == 0) {
            if (!sender.hasPermission("mappleauth.admin.*") && !sender.isOp()) {
                ChatUI.sendError(sender, "Anda tidak memiliki izin untuk menggunakan perintah administrator ini!");
                return true;
            }
            sendAdminHelp(sender);
            return true;
        }

        String sub = args[0].toLowerCase();
        switch (sub) {
            case "reload" -> {
                if (!hasPermission(sender, "mappleauth.admin.reload")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk memuat ulang konfigurasi!");
                    return true;
                }
                plugin.reloadConfig();
                ChatUI.sendSuccess(sender, "Konfigurasi MappleAuth berhasil dimuat ulang!");
            }
            case "info", "profile" -> {
                if (!hasPermission(sender, "mappleauth.admin.info") && !hasPermission(sender, "mappleauth.admin.profile")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk melihat informasi profil akun!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin " + sub + " <username|UUID>");
                    return true;
                }
                handleInfo(sender, args[1]);
            }
            case "setpassword" -> {
                if (!hasPermission(sender, "mappleauth.admin.setpassword")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk mengubah kata sandi akun!");
                    return true;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin setpassword <player> <newPassword>");
                    return true;
                }
                handleSetPassword(sender, args[1], args[2]);
            }
            case "unregister" -> {
                if (!hasPermission(sender, "mappleauth.admin.unregister")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk menghapus akun!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin unregister <player>");
                    return true;
                }
                handleUnregister(sender, args[1]);
            }
            case "lock" -> {
                if (!hasPermission(sender, "mappleauth.admin.lock")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk mengatur status akun resmi!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin lock <player>");
                    return true;
                }
                handleLock(sender, args[1], true);
            }
            case "unlock" -> {
                if (!hasPermission(sender, "mappleauth.admin.unlock")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk mengatur status akun resmi!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin unlock <player>");
                    return true;
                }
                handleLock(sender, args[1], false);
            }
            case "forcelink" -> {
                if (!hasPermission(sender, "mappleauth.admin.forcelink")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk menautkan akun!");
                    return true;
                }
                if (args.length < 3) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin forcelink <javaPlayer> <bedrockXuid> [bedrockName]");
                    return true;
                }
                String bedrockName = (args.length >= 4) ? args[3] : "Bedrock_" + args[2];
                handleForceLink(sender, args[1], args[2], bedrockName);
            }
            case "unlink" -> {
                if (!hasPermission(sender, "mappleauth.admin.unlink")) {
                    ChatUI.sendError(sender, "Anda tidak memiliki izin untuk memutuskan tautan akun!");
                    return true;
                }
                if (args.length < 2) {
                    ChatUI.sendError(sender, "Penggunaan: /mauthadmin unlink <javaPlayer>");
                    return true;
                }
                handleUnlink(sender, args[1]);
            }
            default -> sendAdminHelp(sender);
        }

        return true;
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
                ChatUI.sendError(sender, "Pemain / UUID <yellow>" + target + "</yellow> belum pernah terdaftar di database.");
                return;
            }

            AuthPlayer player = optPlayer.get();
            plugin.getBedrockSyncRepository().findLinkByJavaUuid(player.getUuid()).thenAccept(optLink -> {
                ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "PROFIL: " + player.getUsername());
                ChatUI.sendItem(sender, "UUID", "<yellow>" + player.getUuid() + "</yellow>");
                ChatUI.sendItem(sender, "Tipe Akun", formatAccountType(player.getAccountType()));
                ChatUI.sendItem(sender, "Status Registrasi", player.isRegistered() ? "<green>Terdaftar</green>" : "<red>Belum Terdaftar</red>");
                ChatUI.sendItem(sender, "XUID Bedrock", player.getBedrockXuid() != null ? "<white>" + player.getBedrockXuid() + "</white>" : "<gray>None</gray>");

                if (optLink.isPresent()) {
                    ChatUI.sendItem(sender, "Tautan SJB", "<green>" + optLink.get().bedrockName() + " (" + optLink.get().bedrockXuid() + ")</green>");
                } else {
                    ChatUI.sendItem(sender, "Tautan SJB", "<gray>Tidak Terhubung</gray>");
                }

                ChatUI.sendItem(sender, "IP Terakhir", "<white>" + (player.getLastIp() != null ? player.getLastIp() : "-") + "</white>");
                ChatUI.sendItem(sender, "Login Terakhir", "<white>" + (player.getLastLogin() != null ? player.getLastLogin() : "-") + "</white>");
                ChatUI.sendItem(sender, "Sesi Expiry", player.getSessionExpiry() != null ? "<white>" + player.getSessionExpiry() + "</white>" : "<gray>Expired / None</gray>");
                ChatUI.sendFooter(sender);
            });
        });
    }

    private void handleSetPassword(CommandSender sender, String target, String newPassword) {
        if (newPassword.length() < 6 || newPassword.length() > 32) {
            ChatUI.sendError(sender, "Panjang kata sandi harus antara 6 hingga 32 karakter!");
            return;
        }

        plugin.getAuthRepository().findByUsername(target).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Pemain <yellow>" + target + "</yellow> belum pernah terdaftar!");
                return;
            }

            AuthPlayer player = optPlayer.get();
            String hash = BCrypt.hashpw(newPassword, BCrypt.gensalt(10));
            plugin.getAuthRepository().updatePassword(player.getUuid(), hash).thenRun(() -> {
                ChatUI.sendSuccess(sender, "Kata sandi untuk <yellow>" + player.getUsername() + "</yellow> berhasil diperbarui!");
            });
        });
    }

    private void handleUnregister(CommandSender sender, String target) {
        plugin.getAuthRepository().deleteByUsername(target).thenAccept(success -> {
            if (success) {
                ChatUI.sendSuccess(sender, "Akun <yellow>" + target + "</yellow> berhasil dihapus dari database.");
                Player online = plugin.getServer().getPlayerExact(target);
                if (online != null && online.isOnline()) {
                    plugin.getServer().getScheduler().runTask(plugin, () -> {
                        plugin.getLimboManager().putInLimbo(online, false);
                        ChatUI.sendWarning(online, "Akun Anda telah di-unregister oleh administrator.");
                    });
                }
            } else {
                ChatUI.sendError(sender, "Gagal menghapus akun <yellow>" + target + "</yellow> (mungkin tidak ditemukan).");
            }
        });
    }

    private void handleLock(CommandSender sender, String target, boolean lock) {
        plugin.getAuthRepository().setOfficialLockedByUsername(target, lock).thenAccept(success -> {
            if (success) {
                if (lock) {
                    ChatUI.sendSuccess(sender, "Akun <yellow>" + target + "</yellow> berhasil dialihkan ke mode Akun Resmi (Official).");
                } else {
                    ChatUI.sendSuccess(sender, "Mode akun resmi untuk <yellow>" + target + "</yellow> berhasil dibuka.");
                }
            } else {
                ChatUI.sendError(sender, "Pemain <yellow>" + target + "</yellow> tidak ditemukan di database.");
            }
        });
    }

    private void handleForceLink(CommandSender sender, String javaTarget, String bedrockXuid, String bedrockName) {
        plugin.getAuthRepository().findByUsername(javaTarget).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Pemain Java <yellow>" + javaTarget + "</yellow> belum pernah terdaftar di database!");
                return;
            }

            UUID javaUuid = optPlayer.get().getUuid();
            plugin.getBedrockSyncRepository().linkAccounts(javaUuid, bedrockXuid, bedrockName).thenRun(() -> {
                ChatUI.sendSuccess(sender, "Berhasil menautkan akun Java <yellow>" + javaTarget + "</yellow> ke Bedrock <yellow>" + bedrockName + "</yellow> (" + bedrockXuid + ")!");
            });
        });
    }

    private void handleUnlink(CommandSender sender, String javaTarget) {
        plugin.getAuthRepository().findByUsername(javaTarget).thenAccept(optPlayer -> {
            if (optPlayer.isEmpty()) {
                ChatUI.sendError(sender, "Pemain Java <yellow>" + javaTarget + "</yellow> tidak ditemukan!");
                return;
            }

            plugin.getBedrockSyncRepository().unlinkAccount(optPlayer.get().getUuid()).thenAccept(success -> {
                if (success) {
                    ChatUI.sendSuccess(sender, "Tautan Bedrock untuk akun Java <yellow>" + javaTarget + "</yellow> berhasil dihapus.");
                } else {
                    ChatUI.sendError(sender, "Akun Java <yellow>" + javaTarget + "</yellow> tidak memiliki tautan Bedrock aktif.");
                }
            });
        });
    }

    private String formatAccountType(AccountType type) {
        return switch (type) {
            case OFFICIAL -> "<gold><b>OFFICIAL (Microsoft)</b></gold>";
            case BEDROCK -> "<green><b>BEDROCK (Xbox Live)</b></green>";
            case CRACK -> "<yellow><b>CRACK (Offline)</b></yellow>";
        };
    }

    private void sendAdminHelp(CommandSender sender) {
        ChatUI.sendHeader(sender, "MAPPLEAUTH ADMIN", "PERINTAH ADMINISTRATOR");
        ChatUI.sendItem(sender, "/mauthadmin profile <user|uuid>", "<gray>Lihat detail profil pemain</gray>");
        ChatUI.sendItem(sender, "/mauthadmin setpassword <player> <pw>", "<gray>Setel ulang kata sandi pemain</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unregister <player>", "<gray>Hapus akun pemain dari database</gray>");
        ChatUI.sendItem(sender, "/mauthadmin lock <player>", "<gray>Tetapkan akun sebagai Akun Resmi</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unlock <player>", "<gray>Buka status akun resmi</gray>");
        ChatUI.sendItem(sender, "/mauthadmin forcelink <java> <xuid> [name]", "<gray>Paksa tautkan akun Bedrock</gray>");
        ChatUI.sendItem(sender, "/mauthadmin unlink <java>", "<gray>Putuskan tautan Bedrock</gray>");
        ChatUI.sendItem(sender, "/mauthadmin reload", "<gray>Muat ulang file konfigurasi</gray>");
        ChatUI.sendFooter(sender);
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String label, String[] args) {
        List<String> completions = new ArrayList<>();
        if (!sender.hasPermission("mappleauth.admin.*") && !sender.isOp()) return completions;

        if (args.length == 1) {
            completions.add("info");
            completions.add("profile");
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
            for (Player p : plugin.getServer().getOnlinePlayers()) {
                completions.add(p.getName());
            }
        }

        return completions;
    }
}

package net.mapple.auth.dialog;

import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickCallback;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import org.bukkit.Bukkit;
import org.bukkit.Sound;
import org.bukkit.entity.Player;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class AuthDialogRenderer {

    private static final int DIALOG_WIDTH = 340;
    private static final int BUTTON_WIDTH = 290;
    private static final MiniMessage MM = MiniMessage.miniMessage();

    private static final ClickCallback.Options CALLBACK_OPTIONS = ClickCallback.Options.builder()
            .uses(1)
            .lifetime(Duration.ofMinutes(15))
            .build();

    private final MappleAuth plugin;
    private final Set<UUID> pendingTosPlayers = ConcurrentHashMap.newKeySet();

    public AuthDialogRenderer(MappleAuth plugin) {
        this.plugin = plugin;
    }

    public boolean isPendingTos(UUID uuid) {
        return pendingTosPlayers.contains(uuid);
    }

    public void removePending(UUID uuid) {
        pendingTosPlayers.remove(uuid);
    }

    public void showTosWarningDialog(Player player) {
        pendingTosPlayers.add(player.getUniqueId());

        int dialogWidth = plugin.getConfig().getInt("messages.dialog.width", DIALOG_WIDTH);
        int buttonWidth = plugin.getConfig().getInt("messages.dialog.button-width", BUTTON_WIDTH);

        String titleStr = plugin.getConfig().getString("messages.dialog.title",
                "<gradient:#f5af19:#e17055><b>MAPPLEMC</b></gradient> <dark_gray>•</dark_gray> <gold><b>Peringatan Akun Resmi</b></gold>");
        Component title = MM.deserialize(titleStr);

        String warningText = """
                <gradient:#f5af19:#e17055><b>» PERINGATAN PENGGUNAAN USERNAME RESMI «</b></gradient><newline><newline>
                <gray>Sistem mendeteksi bahwa kamu bermain menggunakan <yellow><b>Launcher Offline / Crack</b></yellow>, namun menggunakan username <white><b>{username}</b></white> yang terdaftar sebagai <gold><b>Akun Resmi Mojang / Microsoft</b></gold>.</gray><newline><newline>
                <gold><b>SYARAT & KETENTUAN (TOS) RESIKO DATA:</b></gold><newline>
                <gray>• Akun kamu saat ini berstatus <yellow><b>CRACKED</b></yellow> di server.</gray><newline>
                <gray>• Jika sewaktu-waktu pemilik sah dari akun resmi Mojang ini bergabung atau mengajukan klaim kepemilikan, maka <red><b>kamu berisiko kehilangan seluruh data, inventaris, dan progres akun ini</b></red>.</gray><newline>
                <gray>• Server <gradient:#f5af19:#e17055><b>MappleMC</b></gradient> <red><b>TIDAK BERTANGGUNG JAWAB</b></red> atas kehilangan data tersebut karena peringatan ini telah diberikan sejak awal.</gray><newline><newline>
                <dark_gray>Centang persetujuan di bawah ini untuk melanjutkan bermain, atau keluar untuk mengganti nickname di launcher.</dark_gray>
                """.replace("{username}", player.getName());

        DialogBody body = DialogBody.plainMessage(MM.deserialize(warningText), dialogWidth);

        String checkboxStr = plugin.getConfig().getString("messages.dialog.checkbox",
                "<gold>Saya mengerti & menerima risiko kehilangan data jika akun diklaim pemilik asli.</gold>");
        DialogInput agreeCheckbox = DialogInput.bool(
                "tos_agreement",
                MM.deserialize(checkboxStr)
        ).initial(false).build();

        String proceedStr = plugin.getConfig().getString("messages.dialog.proceed-button",
                "<gradient:#f5af19:#e17055><b>✔ Saya Mengerti & Lanjutkan (Proceed)</b></gradient>");
        ActionButton proceedBtn = ActionButton.builder(MM.deserialize(proceedStr))
                .tooltip(MM.deserialize("<gray>Klik untuk melanjutkan masuk ke server (Wajib centang persetujuan)</gray>"))
                .width(buttonWidth)
                .action(DialogAction.customClick((view, audience) -> {
                    Boolean agreed = view.getBoolean("tos_agreement");
                    Bukkit.getScheduler().runTask(plugin, () -> {
                        if (Boolean.TRUE.equals(agreed)) {
                            pendingTosPlayers.remove(player.getUniqueId());
                            plugin.getAuthRepository().setTosAccepted(player.getUniqueId(), true);
                            player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                            player.sendMessage(MM.deserialize("<dark_gray>[<gradient:#f5af19:#e17055><bold>MappleAuth</bold></gradient>]</dark_gray> <gold>Persetujuan ToS diterima. Selamat bermain di server MappleMC!</gold>"));
                        } else {
                            player.playSound(player.getLocation(), Sound.ENTITY_VILLAGER_NO, 1.0f, 1.0f);
                            player.sendMessage(MM.deserialize("<dark_gray>[<gradient:#f5af19:#e17055><bold>MappleAuth</bold></gradient>]</dark_gray> <red><b>[!] PERINGATAN:</b> Kamu wajib mencentang kotak <b>'Saya mengerti & menerima risiko'</b> untuk dapat melanjutkan!</red>"));
                            showTosWarningDialog(player);
                        }
                    });
                }, CALLBACK_OPTIONS))
                .build();

        String disconnectStr = plugin.getConfig().getString("messages.dialog.disconnect-button",
                "<red><b>✕ Keluar dari Server (Disconnect)</b></red>");
        ActionButton disconnectBtn = ActionButton.builder(MM.deserialize(disconnectStr))
                .tooltip(MM.deserialize("<gray>Keluar dari server untuk mengganti username di launcher</gray>"))
                .width(buttonWidth)
                .action(DialogAction.customClick((view, audience) -> {
                    Bukkit.getScheduler().runTask(plugin, () -> {
                        pendingTosPlayers.remove(player.getUniqueId());
                        player.kick(MM.deserialize(
                                "<red><b>Kamu memilih untuk keluar dari server.</b><newline><newline>" +
                                "<yellow>Silakan ganti nickname di launcher kamu dengan nama lain yang belum terdaftar di Mojang agar data kamu aman dan permanen!</yellow></red>"
                        ));
                    });
                }, CALLBACK_OPTIONS))
                .build();

        DialogBase base = DialogBase.builder(title)
                .canCloseWithEscape(false)
                .pause(false)
                .body(List.of(body))
                .inputs(List.of(agreeCheckbox))
                .build();

        Dialog dialog = Dialog.create(factory -> factory.empty().base(base).type(DialogType.multiAction(List.of(proceedBtn), disconnectBtn, 1)));
        player.showDialog(dialog);
    }
}

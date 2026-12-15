package net.mappleproject.mappleauth.dialog;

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
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.ActivityEventType;
import net.mappleproject.mappleauth.util.PaperChatUI;
import net.mappleproject.mappleauth.util.SchedulerUtil;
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
                "<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient> <dark_gray>•</dark_gray> <gold><b>Official Username Notice</b></gold>");
        Component title = MM.deserialize(titleStr);

        String warningText = """
                <gradient:#f5af19:#e17055><b>» OFFICIAL USERNAME USAGE NOTICE «</b></gradient><newline><newline>
                <gray>The system detected that you are connecting using an <yellow><b>Offline / Cracked Launcher</b></yellow>, but using the username <white><b>{username}</b></white> which is registered as an <gold><b>Official Account</b></gold>.</gray><newline><newline>
                <gold><b>TERMS OF SERVICE (TOS) & DATA RISK NOTICE:</b></gold><newline>
                <gray>• Your account is currently recognized as <yellow><b>CRACKED</b></yellow> on the server.</gray><newline>
                <gray>• If the legitimate owner of this Mojang account joins or claims ownership in the future, <red><b>you risk losing all player data, inventory, and progression associated with this username</b></red>.</gray><newline>
                <gray>• The server <gradient:#f5af19:#e17055><b>MappleAuth</b></gradient> <red><b>HOLDS NO RESPONSIBILITY</b></red> for any lost data as this warning was presented upon first connection.</gray><newline><newline>
                <dark_gray>Check the agreement box below to proceed, or disconnect to change your username in your launcher.</dark_gray>
                """.replace("{username}", player.getName());

        DialogBody body = DialogBody.plainMessage(MM.deserialize(warningText), dialogWidth);

        String checkboxStr = plugin.getConfig().getString("messages.dialog.checkbox",
                "<gold>I understand & accept the risk of data loss if claimed by the official account owner.</gold>");
        DialogInput agreeCheckbox = DialogInput.bool(
                "tos_agreement",
                MM.deserialize(checkboxStr)
        ).initial(false).build();

        String proceedStr = plugin.getConfig().getString("messages.dialog.proceed-button",
                "<gradient:#f5af19:#e17055><b>✔ I Understand & Proceed</b></gradient>");
        ActionButton proceedBtn = ActionButton.builder(MM.deserialize(proceedStr))
                .tooltip(MM.deserialize("<gray>Click to proceed into the server (Agreement checkbox required)</gray>"))
                .width(buttonWidth)
                .action(DialogAction.customClick((view, audience) -> {
                    Boolean agreed = view.getBoolean("tos_agreement");
                    SchedulerUtil.runEntity(plugin, player, () -> {
                        if (Boolean.TRUE.equals(agreed)) {
                            pendingTosPlayers.remove(player.getUniqueId());
                            if (plugin.isProxyBridgeMode() && plugin.getBridgeListener() != null) {
                                plugin.getBridgeListener().sendTosAccepted(player);
                            } else if (plugin.getAuthRepository() != null) {
                                plugin.getAuthRepository().setTosAccepted(player.getUniqueId(), true);
                                if (plugin.getActivityLogService() != null) {
                                    String ip = player.getAddress() != null && player.getAddress().getAddress() != null
                                            ? player.getAddress().getAddress().getHostAddress() : null;
                                    plugin.getActivityLogService().log(
                                            ActivityEventType.TOS_ACCEPT,
                                            player.getUniqueId(),
                                            player.getName(),
                                            null,
                                            null,
                                            ip,
                                            "Standalone"
                                    );
                                }
                            }
                            player.playSound(player.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1.0f, 1.2f);
                            PaperChatUI.sendSuccess(player, "ToS agreement accepted. Welcome to MappleAuth!");
                        } else {
                            player.playSound(player.getLocation(), Sound.ENTITY_VILLAGER_NO, 1.0f, 1.0f);
                            PaperChatUI.sendWarning(player, "You must check the <b>'I understand & accept the risk'</b> box to proceed!");
                            showTosWarningDialog(player);
                        }
                    });
                }, CALLBACK_OPTIONS))
                .build();

        String disconnectStr = plugin.getConfig().getString("messages.dialog.disconnect-button",
                "<red><b>✕ Disconnect from Server</b></red>");
        ActionButton disconnectBtn = ActionButton.builder(MM.deserialize(disconnectStr))
                .tooltip(MM.deserialize("<gray>Disconnect from the server to change your username in your launcher</gray>"))
                .width(buttonWidth)
                .action(DialogAction.customClick((view, audience) -> {
                    SchedulerUtil.runEntity(plugin, player, () -> {
                        pendingTosPlayers.remove(player.getUniqueId());
                        player.kick(MM.deserialize(
                                "<red><b>You chose to disconnect from the server.</b><newline><newline>" +
                                "<yellow>Please change your launcher username to an unregistered name to keep your progress safe and permanent!</yellow></red>"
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

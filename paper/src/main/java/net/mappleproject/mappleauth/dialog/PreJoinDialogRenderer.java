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
import net.mappleproject.mappleauth.util.ChatUI;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Builds Paper 1.21.6+ Configuration Phase native dialogs for pre-join
 * Register (+ ToS notice), Login (with Forgot Password), and Password Reset Code flows.
 */
public class PreJoinDialogRenderer {

    private static final int DEFAULT_WIDTH = 340;
    private static final int DEFAULT_BUTTON_WIDTH = 140;
    private static final MiniMessage MM = MiniMessage.miniMessage();

    private static final ClickCallback.Options CALLBACK_OPTIONS = ClickCallback.Options.builder()
            .uses(1)
            .lifetime(Duration.ofMinutes(15))
            .build();

    @FunctionalInterface
    public interface RegisterSubmitHandler {
        void onSubmit(String password, String confirmPassword, boolean tosAgreed);
    }

    @FunctionalInterface
    public interface LoginSubmitHandler {
        void onSubmit(String password);
    }

    @FunctionalInterface
    public interface ForgotSubmitHandler {
        void onSubmit(String resetCode, String newPassword, String repeatPassword);
    }

    private final MappleAuth plugin;

    public PreJoinDialogRenderer(MappleAuth plugin) {
        this.plugin = plugin;
    }

    public Dialog createRegisterDialog(
            String username,
            boolean requireTos,
            String errorMessage,
            RegisterSubmitHandler onRegister,
            Runnable onDisconnect
    ) {
        int width = plugin.getConfig().getInt("messages.dialog.width", DEFAULT_WIDTH);
        int singleButtonWidth = plugin.getConfig().getInt("messages.dialog.button-width", 290);
        String safeUser = ChatUI.escapeMiniMessage(username);

        StringBuilder bodyText = new StringBuilder();
        bodyText.append("<gradient:#f5af19:#e17055><b>» ACCOUNT REGISTRATION «</b></gradient><newline><newline>")
                .append("<gray>Welcome, <white><b>").append(safeUser).append("</b></white>. Create a password to protect your account.</gray><newline>")
                .append("<dark_gray>Note: Password text is visible on screen while typing.</dark_gray>");

        if (requireTos) {
            bodyText.append("<newline><newline><gold><b>OFFICIAL USERNAME NOTICE & TOS:</b></gold><newline>")
                    .append("<gray>• You are connecting via an Offline / Cracked launcher using an Official username.</gray><newline>")
                    .append("<gray>• If the Mojang owner claims this name later, <red><b>all local data/progression will be lost</b></red>.</gray>");
        }

        if (errorMessage != null && !errorMessage.isBlank()) {
            bodyText.append("<newline><newline><red><b>» ERROR:</b> ").append(errorMessage).append("</red>");
        }

        List<DialogBody> bodies = List.of(DialogBody.plainMessage(MM.deserialize(bodyText.toString()), width));
        List<DialogInput> inputs = new ArrayList<>();
        inputs.add(DialogInput.text("password", MM.deserialize("<gold>Password</gold>"))
                .width(Math.min(width - 20, 260))
                .maxLength(64)
                .build());
        inputs.add(DialogInput.text("confirm_password", MM.deserialize("<gold>Confirm Password</gold>"))
                .width(Math.min(width - 20, 260))
                .maxLength(64)
                .build());
        if (requireTos) {
            String checkboxStr = plugin.getConfig().getString("messages.dialog.checkbox",
                    "<gold>I understand & accept the risk of data loss if claimed by the official account owner.</gold>");
            inputs.add(DialogInput.bool("tos_agreement", MM.deserialize(checkboxStr)).initial(false).build());
        }

        ActionButton registerBtn = ActionButton.builder(MM.deserialize("<gradient:#f5af19:#e17055><b>✔ Register & Join</b></gradient>"))
                .tooltip(MM.deserialize("<gray>Create account and enter server</gray>"))
                .width(singleButtonWidth)
                .action(DialogAction.customClick((view, audience) -> {
                    String pw = safeText(view.getText("password"));
                    String confirm = safeText(view.getText("confirm_password"));
                    boolean tosAgreed = !requireTos || Boolean.TRUE.equals(view.getBoolean("tos_agreement"));
                    onRegister.onSubmit(pw, confirm, tosAgreed);
                }, CALLBACK_OPTIONS))
                .build();

        ActionButton disconnectBtn = buildDisconnectButton(singleButtonWidth, onDisconnect);

        Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient> <dark_gray>•</dark_gray> <white><b>Register</b></white>");
        DialogBase base = buildDialogBase(title, bodies, inputs);

        return Dialog.create(factory -> factory.empty()
                .base(base)
                .type(DialogType.multiAction(List.of(registerBtn), disconnectBtn, 1)));
    }

    public Dialog createLoginDialog(
            String username,
            String feedbackMessage,
            boolean feedbackIsError,
            LoginSubmitHandler onLogin,
            Runnable onForgotPassword,
            Runnable onDisconnect
    ) {
        int width = plugin.getConfig().getInt("messages.dialog.width", DEFAULT_WIDTH);
        int singleButtonWidth = plugin.getConfig().getInt("messages.dialog.button-width", 290);
        int actionWidth = Math.max(120, (singleButtonWidth - 10) / 2);
        String safeUser = ChatUI.escapeMiniMessage(username);

        StringBuilder bodyText = new StringBuilder();
        bodyText.append("<gradient:#f5af19:#e17055><b>» AUTHENTICATION REQUIRED «</b></gradient><newline><newline>")
                .append("<gray>Account: <white><b>").append(safeUser).append("</b></white></gray><newline>")
                .append("<gray>Enter your password below before entering the server.</gray><newline>")
                .append("<dark_gray>Note: Password text is visible on screen while typing.</dark_gray>");

        if (feedbackMessage != null && !feedbackMessage.isBlank()) {
            String color = feedbackIsError ? "red" : "green";
            String prefix = feedbackIsError ? "» ERROR:" : "» SUCCESS:";
            bodyText.append("<newline><newline><").append(color).append("><b>").append(prefix).append("</b> ")
                    .append(feedbackMessage).append("</").append(color).append(">");
        }

        List<DialogBody> bodies = List.of(DialogBody.plainMessage(MM.deserialize(bodyText.toString()), width));
        List<DialogInput> inputs = List.of(
                DialogInput.text("password", MM.deserialize("<gold>Password</gold>"))
                        .width(Math.min(width - 20, 260))
                        .maxLength(64)
                        .build()
        );

        ActionButton loginBtn = ActionButton.builder(MM.deserialize("<gradient:#f5af19:#e17055><b>✔ Login</b></gradient>"))
                .tooltip(MM.deserialize("<gray>Submit password and join server</gray>"))
                .width(actionWidth)
                .action(DialogAction.customClick((view, audience) ->
                        onLogin.onSubmit(safeText(view.getText("password"))), CALLBACK_OPTIONS))
                .build();

        ActionButton forgotBtn = ActionButton.builder(MM.deserialize("<yellow><b>Forgot Password</b></yellow>"))
                .tooltip(MM.deserialize("<gray>Use a staff-issued reset code</gray>"))
                .width(actionWidth)
                .action(DialogAction.customClick((view, audience) -> onForgotPassword.run(), CALLBACK_OPTIONS))
                .build();

        ActionButton disconnectBtn = buildDisconnectButton(singleButtonWidth, onDisconnect);

        Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient> <dark_gray>•</dark_gray> <white><b>Login</b></white>");
        DialogBase base = buildDialogBase(title, bodies, inputs);

        return Dialog.create(factory -> factory.empty()
                .base(base)
                .type(DialogType.multiAction(List.of(loginBtn, forgotBtn), disconnectBtn, 2)));
    }

    public Dialog createForgotPasswordDialog(
            String username,
            String errorMessage,
            ForgotSubmitHandler onSubmitReset,
            Runnable onBackToLogin,
            Runnable onDisconnect
    ) {
        int width = plugin.getConfig().getInt("messages.dialog.width", DEFAULT_WIDTH);
        int singleButtonWidth = plugin.getConfig().getInt("messages.dialog.button-width", 290);
        int actionWidth = Math.max(120, (singleButtonWidth - 10) / 2);
        String safeUser = ChatUI.escapeMiniMessage(username);

        StringBuilder bodyText = new StringBuilder();
        bodyText.append("<gradient:#f5af19:#e17055><b>» PASSWORD RESET CODE «</b></gradient><newline><newline>")
                .append("<gray>Account: <white><b>").append(safeUser).append("</b></white></gray><newline>")
                .append("<gray>Enter the temporary reset code issued by staff along with your new password.</gray>");

        if (errorMessage != null && !errorMessage.isBlank()) {
            bodyText.append("<newline><newline><red><b>» ERROR:</b> ").append(errorMessage).append("</red>");
        }

        List<DialogBody> bodies = List.of(DialogBody.plainMessage(MM.deserialize(bodyText.toString()), width));
        int inputWidth = Math.min(width - 20, 260);
        List<DialogInput> inputs = List.of(
                DialogInput.text("reset_code", MM.deserialize("<gold>Reset Code</gold>"))
                        .width(inputWidth)
                        .maxLength(32)
                        .build(),
                DialogInput.text("new_password", MM.deserialize("<gold>New Password</gold>"))
                        .width(inputWidth)
                        .maxLength(64)
                        .build(),
                DialogInput.text("repeat_password", MM.deserialize("<gold>Repeat New Password</gold>"))
                        .width(inputWidth)
                        .maxLength(64)
                        .build()
        );

        ActionButton submitBtn = ActionButton.builder(MM.deserialize("<gradient:#f5af19:#e17055><b>✔ Reset Password</b></gradient>"))
                .tooltip(MM.deserialize("<gray>Apply new password using reset code</gray>"))
                .width(actionWidth)
                .action(DialogAction.customClick((view, audience) -> onSubmitReset.onSubmit(
                        safeText(view.getText("reset_code")),
                        safeText(view.getText("new_password")),
                        safeText(view.getText("repeat_password"))
                ), CALLBACK_OPTIONS))
                .build();

        ActionButton backBtn = ActionButton.builder(MM.deserialize("<gray><b>« Back to Login</b></gray>"))
                .tooltip(MM.deserialize("<gray>Return to password login</gray>"))
                .width(actionWidth)
                .action(DialogAction.customClick((view, audience) -> onBackToLogin.run(), CALLBACK_OPTIONS))
                .build();

        ActionButton disconnectBtn = buildDisconnectButton(singleButtonWidth, onDisconnect);

        Component title = MM.deserialize("<gradient:#f5af19:#e17055><b>MAPPLEAUTH</b></gradient> <dark_gray>•</dark_gray> <white><b>Reset Password</b></white>");
        DialogBase base = buildDialogBase(title, bodies, inputs);

        return Dialog.create(factory -> factory.empty()
                .base(base)
                .type(DialogType.multiAction(List.of(submitBtn, backBtn), disconnectBtn, 2)));
    }

    /**
     * Uses {@code CLOSE} so clicking any action immediately closes the dialog on the client
     * (preventing both "Waiting for Server" and a stuck dialog screen on disconnect).
     */
    static final DialogBase.DialogAfterAction DEFAULT_AFTER_ACTION = DialogBase.DialogAfterAction.CLOSE;

    static DialogBase buildDialogBase(Component title, List<DialogBody> bodies, List<DialogInput> inputs) {
        return applyBaseSettings(DialogBase.builder(title), bodies, inputs).build();
    }

    static DialogBase.Builder applyBaseSettings(
            DialogBase.Builder builder,
            List<DialogBody> bodies,
            List<DialogInput> inputs
    ) {
        return builder
                .canCloseWithEscape(false)
                .pause(false)
                .afterAction(DEFAULT_AFTER_ACTION)
                .body(bodies)
                .inputs(inputs);
    }

    private ActionButton buildDisconnectButton(int width, Runnable onDisconnect) {
        return ActionButton.builder(MM.deserialize("<red><b>✕ Disconnect</b></red>"))
                .tooltip(MM.deserialize("<gray>Leave server</gray>"))
                .width(width)
                .action(DialogAction.customClick((view, audience) -> onDisconnect.run(), CALLBACK_OPTIONS))
                .build();
    }

    private static String safeText(String raw) {
        return raw != null ? raw : "";
    }
}

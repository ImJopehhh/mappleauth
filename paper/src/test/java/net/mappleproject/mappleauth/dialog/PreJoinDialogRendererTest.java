package net.mappleproject.mappleauth.dialog;

import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import net.kyori.adventure.text.Component;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PreJoinDialogRendererTest {

    @Test
    void preJoinDialogBaseUsesCloseAfterActionWithoutPauseOrEscape() {
        RecordingBuilder builder = new RecordingBuilder();
        PreJoinDialogRenderer.applyBaseSettings(builder, List.of(), List.of());

        assertEquals(DialogBase.DialogAfterAction.CLOSE, PreJoinDialogRenderer.DEFAULT_AFTER_ACTION);
        assertEquals(DialogBase.DialogAfterAction.CLOSE, builder.afterAction);
        assertEquals(Boolean.FALSE, builder.pause);
        assertEquals(Boolean.FALSE, builder.canCloseWithEscape);
    }

    private static final class RecordingBuilder implements DialogBase.Builder {
        private Boolean canCloseWithEscape;
        private Boolean pause;
        private DialogBase.DialogAfterAction afterAction;

        @Override
        public DialogBase.Builder externalTitle(Component externalTitle) {
            return this;
        }

        @Override
        public DialogBase.Builder canCloseWithEscape(boolean canCloseWithEscape) {
            this.canCloseWithEscape = canCloseWithEscape;
            return this;
        }

        @Override
        public DialogBase.Builder pause(boolean pause) {
            this.pause = pause;
            return this;
        }

        @Override
        public DialogBase.Builder afterAction(DialogBase.DialogAfterAction afterAction) {
            this.afterAction = afterAction;
            return this;
        }

        @Override
        public DialogBase.Builder body(List<? extends DialogBody> body) {
            return this;
        }

        @Override
        public DialogBase.Builder inputs(List<? extends DialogInput> inputs) {
            return this;
        }

        @Override
        public DialogBase build() {
            return null;
        }
    }
}

package net.mapple.auth.floodgate;

import net.kyori.adventure.text.minimessage.MiniMessage;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.database.BedrockSyncRepository.BedrockLink;
import net.mapple.auth.model.AuthPlayer;
import org.bukkit.entity.Player;
import org.geysermc.floodgate.api.handshake.HandshakeData;
import org.geysermc.floodgate.api.handshake.HandshakeHandler;
import org.geysermc.floodgate.util.BedrockData;
import org.geysermc.floodgate.util.LinkedPlayer;

import java.util.Optional;
import java.util.UUID;

public class BedrockHandshakeHandler implements HandshakeHandler {

    private final MappleAuth plugin;

    public BedrockHandshakeHandler(MappleAuth plugin) {
        this.plugin = plugin;
    }

    @Override
    public void handle(HandshakeData data) {
        if (!data.isFloodgatePlayer()) {
            return;
        }

        BedrockData bedrockData = data.getBedrockData();
        if (bedrockData == null) {
            return;
        }

        String xuid = bedrockData.getXuid();
        if (xuid == null || xuid.isEmpty()) {
            return;
        }

        // 1. Cek apakah XUID Bedrock tertaut ke akun Java (pencarian O(1) in-memory cache)
        Optional<BedrockLink> optLink = plugin.getBedrockSyncService().getCachedLinkByXuid(xuid);
        if (optLink.isEmpty()) {
            // Belum tertaut, biarkan login normal sebagai Bedrock ber-prefix
            return;
        }

        BedrockLink link = optLink.get();
        UUID javaUuid = link.javaUuid();
        String javaUsername = link.javaUsername();

        // 2. Pemeriksaan Anti-Duplikasi: Apakah akun Java sudah online di server?
        Player onlineJava = plugin.getServer().getPlayer(javaUuid);
        if (onlineJava != null && onlineJava.isOnline()) {
            plugin.getLogger().warning("[SJB Guard] Blocked Bedrock login for XUID " + xuid + " (" + javaUsername + "): Java account is already connected!");
            data.setDisconnectReason(serializeReason("<red>Your linked Java account (<yellow>" + javaUsername + "</yellow>) is already connected to the server!</red>"));
            return;
        }

        // 3. Verifikasi Akun Java di Database MappleAuth
        Optional<AuthPlayer> optAuthPlayer = plugin.getAuthRepository().findByUuid(javaUuid).join();
        if (optAuthPlayer.isEmpty()) {
            plugin.getLogger().severe("[SJB Guard] Fatal: Linked Java account UUID " + javaUuid + " (" + javaUsername + ") not found in mappleauth_users!");
            data.setDisconnectReason(serializeReason("<red>Security Violation: Linked Java account was not found in the database!</red>"));
            return;
        }

        try {
            // 4. Injeksi LinkedPlayer ke Floodgate HandshakeData
            // Floodgate secara otomatis akan:
            // a. Menghilangkan prefix titik (.) dari username
            // b. Mengganti UUID Bedrock menjadi Java UUID
            // c. Menginjeksi GameProfile(javaUuid, javaUsername) ke Paper LoginListener
            LinkedPlayer linkedPlayer = LinkedPlayer.of(javaUsername, javaUuid, data.getJavaUniqueId());
            data.setLinkedPlayer(linkedPlayer);

            // 5. Daftarkan sesi pengawalan ketat (Checkpoint 1 -> Checkpoint 2 -> Checkpoint 4)
            plugin.getBedrockSyncService().registerPendingHandshake(javaUuid, xuid, javaUsername);

            plugin.getLogger().info("[SJB Guard] Bedrock player " + bedrockData.getUsername() + " (XUID: " + xuid + ") successfully transformed to Java identity: " + javaUsername + " (" + javaUuid + ")");
        } catch (Throwable t) {
            plugin.getLogger().log(java.util.logging.Level.SEVERE, "[SJB Guard] Error transforming Bedrock player to Java identity!", t);
            data.setDisconnectReason(serializeReason("<red>Fatal Error during Bedrock to Java identity transformation. Please contact admin!</red>"));
        }
    }

    private String serializeReason(String miniMessageText) {
        try {
            return net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer.plainText().serialize(
                    MiniMessage.miniMessage().deserialize(miniMessageText)
            );
        } catch (Throwable ignored) {
            return miniMessageText.replaceAll("<[^>]*>", "");
        }
    }
}

package net.mapple.auth.protocol;

import com.comphenix.protocol.PacketType;
import com.comphenix.protocol.ProtocolLibrary;
import com.comphenix.protocol.events.PacketAdapter;
import com.comphenix.protocol.events.PacketContainer;
import com.comphenix.protocol.events.PacketEvent;
import com.comphenix.protocol.injector.netty.channel.NettyChannelInjector;
import com.comphenix.protocol.injector.temporary.TemporaryPlayerFactory;
import com.comphenix.protocol.reflect.FuzzyReflection;
import com.comphenix.protocol.reflect.accessors.Accessors;
import com.comphenix.protocol.reflect.accessors.FieldAccessor;
import com.comphenix.protocol.wrappers.WrappedChatComponent;
import net.mapple.auth.MappleAuth;
import net.mapple.auth.model.AccountType;
import net.mapple.auth.model.AuthPlayer;
import net.mapple.auth.mojang.EncryptionUtil;
import net.mapple.auth.mojang.MojangService;
import org.bukkit.entity.Player;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.sql.Timestamp;
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

import static com.comphenix.protocol.PacketType.Login.Client.ENCRYPTION_BEGIN;
import static com.comphenix.protocol.PacketType.Login.Client.START;
import static com.comphenix.protocol.PacketType.Login.Server.DISCONNECT;

public class ProtocolLibAuthListener extends PacketAdapter {

    private final MappleAuth plugin;
    private final Map<InetSocketAddress, LoginSession> sessions = new ConcurrentHashMap<>();

    public ProtocolLibAuthListener(MappleAuth plugin) {
        super(params()
                .plugin(plugin)
                .types(START, ENCRYPTION_BEGIN)
                .optionAsync());
        this.plugin = plugin;
    }

    public static void register(MappleAuth plugin) {
        ProtocolLibrary.getProtocolManager()
                .getAsynchronousManager()
                .registerAsyncHandler(new ProtocolLibAuthListener(plugin))
                .start();
    }

    @Override
    public void onPacketReceiving(PacketEvent packetEvent) {
        if (packetEvent.isCancelled()) {
            return;
        }

        Player player = packetEvent.getPlayer();
        PacketType type = packetEvent.getPacketType();

        if (type == START) {
            onLoginStart(packetEvent, player);
        } else if (type == ENCRYPTION_BEGIN) {
            onEncryptionBegin(packetEvent, player);
        }
    }

    private void onLoginStart(PacketEvent packetEvent, Player player) {
        PacketContainer packet = packetEvent.getPacket();
        String username = packet.getStrings().read(0);
        if (username == null || username.trim().isEmpty()) {
            return;
        }

        InetSocketAddress address = player.getAddress();

        UUID clientUuid = packet.getUUIDs().readSafely(0);

        boolean isBedrock = plugin.getFloodgateService().isBedrockUsername(username)
                || plugin.getFloodgateService().isFloodgateId(clientUuid)
                || plugin.getFloodgateService().isBedrockAddress(address)
                || isFloodgateChannel(player);

        if (isBedrock) {
            String prefix = plugin.getFloodgateService().getPlayerPrefix();
            if (prefix == null || prefix.isEmpty()) {
                prefix = ".";
            }
            String bedrockUsername = username.startsWith(prefix) ? username : (prefix + username);
            packet.getStrings().write(0, bedrockUsername);

            LoginSession session = new LoginSession(bedrockUsername);
            session.setAccountType(AccountType.BEDROCK);
            session.setAuthenticated(true);
            sessions.put(address, session);
            plugin.getLogger().info("[MappleAuth] " + bedrockUsername + " is Bedrock player. Injected prefix into START packet.");
            return;
        }

        LoginSession existingSession = sessions.get(address);
        if (existingSession != null && existingSession.isAuthenticated()) {
            plugin.getLogger().info("[MappleAuth] Passing verified START packet for " + username + " to Paper server.");
            return;
        }

        sessions.remove(address);

        // Tahan paket di processing pipeline ProtocolLib
        packetEvent.getAsyncMarker().incrementProcessingDelay();

        plugin.getServer().getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                // Cek apakah akun sudah terdaftar dan di-lock sebagai Official di database lokal
                java.util.Optional<AuthPlayer> optDbPlayer = plugin.getAuthRepository().findByUsername(username).join();
                boolean isLockedOfficial = optDbPlayer.isPresent() && optDbPlayer.get().isOfficialLocked();

                if (isLockedOfficial) {
                    boolean isClientClaimingOnline = (clientUuid != null && clientUuid.version() == 4);
                    if (!isClientClaimingOnline) {
                        // Tolak secara sopan launcher crack yang mencoba membajak akun resmi yang telah terkunci
                        plugin.getLogger().warning("[MappleAuth] Blocked cracked client trying to join locked official account: " + username);
                        String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                "<gradient:#f5af19:#e17055><b>MappleMC Security</b></gradient><newline><newline>" +
                                "<gray>Akun <b><yellow>" + username + "</yellow></b> telah terverifikasi sebagai <gold><b>Akun Resmi Microsoft</b></gold>.</gray><newline>" +
                                "<white>Silakan gunakan launcher Minecraft Original resmi untuk melanjutkan.</white>");
                        kickPlayer(player, kickMsg);
                        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                            packetEvent.setCancelled(true);
                        }
                        return;
                    }

                    // FAST-PATH: Akun resmi terdaftar, langsung kirim Encryption Request tanpa query Mojang UUID API lagi!
                    byte[] verifyToken = EncryptionUtil.generateVerifyToken();
                    LoginSession session = new LoginSession(username);
                    session.setVerifyToken(verifyToken);
                    session.setOfficialCandidate(true);
                    sessions.put(address, session);

                    PacketContainer encRequest = new PacketContainer(PacketType.Login.Server.ENCRYPTION_BEGIN);
                    encRequest.getStrings().write(0, "");
                    encRequest.getByteArrays().write(0, EncryptionUtil.getPublicKey().getEncoded());
                    encRequest.getByteArrays().write(1, verifyToken);
                    encRequest.getBooleans().writeSafely(0, true);

                    ProtocolLibrary.getProtocolManager().sendServerPacket(player, encRequest);
                    plugin.getLogger().info("[MappleAuth] Fast-path encryption sent for locked official player: " + username);

                    synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                        packetEvent.setCancelled(true);
                    }
                    return;
                }

                java.util.Optional<UUID> optMojangUuid = plugin.getMojangService().getMojangUuid(username).join();

                if (optMojangUuid.isPresent()) {
                    UUID mojangUuid = optMojangUuid.get();
                    // Cek apakah launcher ini mengklaim online resmi (Official Microsoft Launcher):
                    // Launcher resmi 1.20.2+ mengirimkan official mojangUuid (v4).
                    // Launcher crack mengirimkan offline UUID (v3) atau null.
                    boolean isClientClaimingOnline = (clientUuid != null && (clientUuid.equals(mojangUuid) || clientUuid.version() == 4));

                    if (isClientClaimingOnline) {
                        // CALON AKUN OFFICIAL (Official Launcher): Kirim Encryption Request resmi
                        byte[] verifyToken = EncryptionUtil.generateVerifyToken();
                        LoginSession session = new LoginSession(username);
                        session.setVerifyToken(verifyToken);
                        session.setOfficialCandidate(true);
                        sessions.put(address, session);

                        PacketContainer encRequest = new PacketContainer(PacketType.Login.Server.ENCRYPTION_BEGIN);
                        encRequest.getStrings().write(0, "");
                        encRequest.getByteArrays().write(0, EncryptionUtil.getPublicKey().getEncoded());
                        encRequest.getByteArrays().write(1, verifyToken);
                        encRequest.getBooleans().writeSafely(0, true);

                        ProtocolLibrary.getProtocolManager().sendServerPacket(player, encRequest);
                        plugin.getLogger().info("[MappleAuth] " + username + " (Official Launcher) is OFFICIAL candidate. Sent Mojang Encryption Request.");

                        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                            packetEvent.setCancelled(true);
                        }
                    } else {
                        boolean allowCracked = plugin.getConfig().getBoolean("settings.allow-cracked-on-official-name",
                                plugin.getConfig().getBoolean("settings.allow-cracked-on-premium-name", true));
                        if (allowCracked) {
                            // PEMAIN CRACK MENGGUNAKAN NAMA RESMI MOJANG (Misal: ElestialNdut di TLauncher):
                            // Izinkan masuk sebagai CRACKED (Offline Mode), tandai untuk ToS Dialog saat join!
                            LoginSession session = new LoginSession(username);
                            session.setAccountType(AccountType.CRACK);
                            session.setAuthenticated(true);
                            session.setFlaggedCrackedUsingOfficial(true);
                            sessions.put(address, session);

                            plugin.getLogger().warning("[MappleAuth] " + username + " detected as CRACK launcher using an OFFICIAL username! Proceeding with offline login + ToS Dialog.");
                            // Biarkan paket START diteruskan ke Paper normal
                        } else {
                            // STRICT ANTI-SPOOFING MODE: Tolak launcher crack yang menggunakan nama official
                            plugin.getLogger().warning("[MappleAuth] " + username + " blocked: strict anti-spoofing enabled in config.yml.");
                            String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                    plugin.getConfig().getString("settings.premium-spoof-kick-message",
                                            "Akun ini terdaftar sebagai Akun Official Mojang / Microsoft.\nHarap gunakan launcher resmi atau ganti nama Anda."));
                            kickPlayer(player, kickMsg);
                            synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                                packetEvent.setCancelled(true);
                            }
                        }
                    }
                } else {
                    // PEMAIN CRACK / OFFLINE MURNI (Username belum terdaftar di Mojang):
                    LoginSession session = new LoginSession(username);
                    session.setAccountType(AccountType.CRACK);
                    session.setAuthenticated(true);
                    session.setFlaggedCrackedUsingOfficial(false);
                    sessions.put(address, session);

                    plugin.getLogger().info("[MappleAuth] " + username + " is OFFLINE account. Proceeding with cracked login.");
                    // Biarkan paket START diteruskan ke Paper normal
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error checking username " + username, e);
            } finally {
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void onEncryptionBegin(PacketEvent packetEvent, Player player) {
        InetSocketAddress address = player.getAddress();
        LoginSession session = sessions.get(address);

        // Batalkan paket respon ini dari server vanilla Paper
        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
            packetEvent.setCancelled(true);
        }

        if (session == null || !session.isPremiumCandidate()) {
            kickPlayer(player, "Sesi otentikasi tidak valid.");
            ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            return;
        }

        packetEvent.getAsyncMarker().incrementProcessingDelay();

        plugin.getServer().getScheduler().runTaskAsynchronously(plugin, () -> {
            try {
                PacketContainer packet = packetEvent.getPacket();
                byte[] encryptedSecret = packet.getByteArrays().read(0);
                byte[] encryptedToken = packet.getByteArrays().read(1);

                // 1. Dekripsi verify token dan verifikasi
                byte[] decryptedToken = EncryptionUtil.decryptRsa(encryptedToken);
                if (!Arrays.equals(session.getVerifyToken(), decryptedToken)) {
                    plugin.getLogger().warning("[MappleAuth] Token mismatch for " + session.getUsername());
                    kickPlayer(player, "Verifikasi token handshake gagal (Token Mismatch).");
                    return;
                }

                // 2. Dekripsi shared secret
                byte[] sharedSecret = EncryptionUtil.decryptRsa(encryptedSecret);
                SecretKey loginKey = new SecretKeySpec(sharedSecret, "AES");

                // 3. Aktifkan enkripsi AES/CFB8 di socket Netty Paper DULU!
                Object networkManager = getNetworkManager(player);
                if (networkManager != null) {
                    boolean encOk = enableEncryption(networkManager, loginKey);
                    if (!encOk) {
                        kickPlayer(player, "Gagal mengaktifkan enkripsi jaringan Minecraft.");
                        return;
                    }
                }

                // 4. Hitung Minecraft SHA-1 server hash
                String serverHash = EncryptionUtil.computeServerHash("", sharedSecret, EncryptionUtil.getPublicKey());

                // 5. Verifikasi session ke Mojang Session Server (hasJoined)
                String ip = address.getAddress().getHostAddress();
                MojangService.SessionResult result = plugin.getMojangService().verifySession(session.getUsername(), serverHash, ip).join();

                if (result.verified() && result.onlineUuid() != null) {
                    // TERBUKTI PEMAIN OFFICIAL RESMI!
                    session.setAuthenticated(true);
                    session.setAccountType(AccountType.OFFICIAL);
                    session.setOnlineUuid(result.onlineUuid());
                    session.setExactName(result.exactName());

                    plugin.getLogger().info("[MappleAuth] " + session.getUsername() + " SUCCESS Mojang verification! Assigning Online UUID: " + result.onlineUuid());

                    // Injeksi spoofedUUID dan spoofedProfile ke Paper Connection
                    if (networkManager != null) {
                        setSpoofedData(networkManager, result.onlineUuid(), result.texturesValue(), result.texturesSignature());
                    }

                    // Catat ke Database
                    // Catat ke Database dengan is_official_locked = 1
                    plugin.getAuthRepository().saveOrUpdate(new AuthPlayer(
                            result.onlineUuid(),
                            result.exactName() != null ? result.exactName() : session.getUsername(),
                            AccountType.OFFICIAL,
                            null,
                            true,
                            null,
                            null,
                            new Timestamp(System.currentTimeMillis()),
                            new Timestamp(System.currentTimeMillis()),
                            ip
                    ));

                    // Kirim fake START packet dengan Online UUID asli agar Paper melanjutkan login sebagai Official
                    PacketContainer fakeStart = new PacketContainer(START);
                    fakeStart.getStrings().write(0, result.exactName() != null ? result.exactName() : session.getUsername());
                    fakeStart.getUUIDs().write(0, result.onlineUuid());
                    ProtocolLibrary.getProtocolManager().receiveClientPacket(player, fakeStart, false);
                } else {
                    // GAGAL VERIFIKASI (KASUS 1: CRACK MEMBAJAK NAMA OFFICIAL SEPERTI ElestialNdut)
                    plugin.getLogger().warning("[MappleAuth] SPOOFING DETECTED! " + session.getUsername() + " failed Mojang session verification.");
                    kickPlayer(player, "Akun ini terdaftar sebagai Akun Official Mojang / Microsoft.\nHarap login menggunakan Minecraft Original resmi!");
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error verifying encryption response for " + session.getUsername(), e);
                kickPlayer(player, "Terjadi kesalahan saat memverifikasi sesi Mojang.");
            } finally {
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void kickPlayer(Player player, String reason) {
        try {
            PacketContainer kickPacket = new PacketContainer(DISCONNECT);
            kickPacket.getChatComponents().write(0, WrappedChatComponent.fromText(reason));
            ProtocolLibrary.getProtocolManager().sendServerPacket(player, kickPacket);
        } catch (Exception ignored) {
        } finally {
            player.kickPlayer(reason);
        }
    }

    private Object getNetworkManager(Player player) {
        try {
            Object injector = Accessors.getMethodAccessorOrNull(
                    TemporaryPlayerFactory.class, "getInjectorFromPlayer", Player.class
            ).invoke(null, player);

            FieldAccessor accessor = Accessors.getFieldAccessorOrNull(
                    NettyChannelInjector.class, "networkManager", Object.class
            );
            return accessor.get(injector);
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Failed to get networkManager from player " + player, e);
            return null;
        }
    }

    private boolean enableEncryption(Object networkManager, SecretKey loginKey) {
        try {
            Method cipherMethod = null;
            Method secretKeyMethod = null;

            Class<?> current = networkManager.getClass();
            while (current != null && cipherMethod == null && secretKeyMethod == null) {
                for (Method m : current.getDeclaredMethods()) {
                    Class<?>[] params = m.getParameterTypes();
                    if (params.length == 2 && params[0] == Cipher.class && params[1] == Cipher.class) {
                        cipherMethod = m;
                        cipherMethod.setAccessible(true);
                        break;
                    } else if (params.length == 1 && params[0] == SecretKey.class) {
                        secretKeyMethod = m;
                        secretKeyMethod.setAccessible(true);
                    }
                }
                current = current.getSuperclass();
            }

            if (cipherMethod != null) {
                Cipher decryptCipher = Cipher.getInstance("AES/CFB8/NoPadding");
                decryptCipher.init(Cipher.DECRYPT_MODE, loginKey, new IvParameterSpec(loginKey.getEncoded()));

                Cipher encryptCipher = Cipher.getInstance("AES/CFB8/NoPadding");
                encryptCipher.init(Cipher.ENCRYPT_MODE, loginKey, new IvParameterSpec(loginKey.getEncoded()));

                cipherMethod.invoke(networkManager, decryptCipher, encryptCipher);
                plugin.getLogger().info("[MappleAuth] Successfully enabled AES/CFB8 encryption on connection (" + cipherMethod.getName() + ").");
                return true;
            } else if (secretKeyMethod != null) {
                secretKeyMethod.invoke(networkManager, loginKey);
                plugin.getLogger().info("[MappleAuth] Successfully enabled encryption via SecretKey method: " + secretKeyMethod.getName());
                return true;
            } else {
                plugin.getLogger().severe("[MappleAuth] Could not find any encryption method on " + networkManager.getClass().getName());
                return false;
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "Failed to enable AES/CFB8 encryption on networkManager", e);
            return false;
        }
    }

    private void setSpoofedData(Object networkManager, UUID premiumUUID, String textureValue, String textureSignature) {
        if (networkManager == null || premiumUUID == null) return;
        try {
            Field uuidField = null;
            Class<?> clazz = networkManager.getClass();
            while (clazz != null && uuidField == null) {
                try {
                    uuidField = clazz.getDeclaredField("spoofedUUID");
                } catch (NoSuchFieldException ignored) {
                    clazz = clazz.getSuperclass();
                }
            }
            if (uuidField != null) {
                uuidField.setAccessible(true);
                uuidField.set(networkManager, premiumUUID);
                plugin.getLogger().info("[MappleAuth] Successfully set spoofedUUID: " + premiumUUID);
            } else {
                plugin.getLogger().warning("[MappleAuth] Could not find field spoofedUUID on " + networkManager.getClass());
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Failed to set spoofedUUID on networkManager", e);
        }

        if (textureValue != null) {
            try {
                Field profileField = null;
                Class<?> clazz = networkManager.getClass();
                while (clazz != null && profileField == null) {
                    try {
                        profileField = clazz.getDeclaredField("spoofedProfile");
                    } catch (NoSuchFieldException ignored) {
                        clazz = clazz.getSuperclass();
                    }
                }
                if (profileField != null) {
                    profileField.setAccessible(true);
                    Class<?> propClass = Class.forName("com.mojang.authlib.properties.Property");
                    Object prop;
                    if (textureSignature != null) {
                        prop = propClass.getConstructor(String.class, String.class, String.class)
                                .newInstance("textures", textureValue, textureSignature);
                    } else {
                        prop = propClass.getConstructor(String.class, String.class)
                                .newInstance("textures", textureValue);
                    }
                    Object array = java.lang.reflect.Array.newInstance(propClass, 1);
                    java.lang.reflect.Array.set(array, 0, prop);
                    profileField.set(networkManager, array);
                    plugin.getLogger().info("[MappleAuth] Successfully set spoofedProfile skin textures for " + premiumUUID);
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed to set spoofedProfile on networkManager", e);
            }
        }
    }

    public LoginSession getSession(InetSocketAddress address) {
        return sessions.get(address);
    }

    private boolean isFloodgateChannel(Player player) {
        Object networkManager = getNetworkManager(player);
        if (networkManager == null) return false;
        try {
            Field channelField = null;
            Class<?> clazz = networkManager.getClass();
            while (clazz != null && channelField == null) {
                try {
                    channelField = clazz.getDeclaredField("channel");
                } catch (NoSuchFieldException ignored) {
                    clazz = clazz.getSuperclass();
                }
            }
            if (channelField != null) {
                channelField.setAccessible(true);
                io.netty.channel.Channel ch = (io.netty.channel.Channel) channelField.get(networkManager);
                if (ch != null) {
                    for (String name : ch.pipeline().names()) {
                        String lower = name.toLowerCase();
                        if (lower.contains("floodgate") || lower.contains("geyser")) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }
}


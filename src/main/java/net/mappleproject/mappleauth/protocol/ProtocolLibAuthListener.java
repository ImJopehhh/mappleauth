package net.mappleproject.mappleauth.protocol;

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
import com.comphenix.protocol.reflect.accessors.MethodAccessor;
import com.comphenix.protocol.wrappers.WrappedChatComponent;
import io.papermc.paper.threadedregions.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.serializer.gson.GsonComponentSerializer;
import net.mappleproject.mappleauth.MappleAuth;
import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.model.AuthPlayer;
import net.mappleproject.mappleauth.mojang.EncryptionUtil;
import net.mappleproject.mappleauth.util.SchedulerUtil;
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
    private final Map<String, Long> activeLoginLocks = new ConcurrentHashMap<>();
    private final ScheduledTask cleanupTask;

    // Cached Reflection Objects
    private static MethodAccessor INJECTOR_METHOD_ACCESSOR;
    private static FieldAccessor NETWORK_MANAGER_FIELD_ACCESSOR;
    private static volatile Field CACHED_CHANNEL_FIELD;
    private static volatile Method CACHED_CIPHER_METHOD;
    private static volatile Method CACHED_SECRET_KEY_METHOD;
    private static volatile Field CACHED_SPOOFED_UUID_FIELD;
    private static volatile Field CACHED_SPOOFED_PROFILE_FIELD;
    private static volatile Class<?> CACHED_PROPERTY_CLASS;
    private static volatile java.lang.reflect.Constructor<?> CACHED_PROP_CONST_3;
    private static volatile java.lang.reflect.Constructor<?> CACHED_PROP_CONST_2;

    public ProtocolLibAuthListener(MappleAuth plugin) {
        super(params()
                .plugin(plugin)
                .types(START, ENCRYPTION_BEGIN)
                .optionAsync());
        this.plugin = plugin;

        this.cleanupTask = SchedulerUtil.runAsyncTimer(plugin, () -> {
            long maxAge = 5 * 60 * 1000L;
            sessions.entrySet().removeIf(entry -> entry.getValue().isExpired(maxAge));

            long lockMaxAge = 15 * 1000L;
            long now = System.currentTimeMillis();
            activeLoginLocks.entrySet().removeIf(entry -> (now - entry.getValue()) > lockMaxAge);
        }, 60L, 60L);
    }

    public void shutdown() {
        SchedulerUtil.cancel(cleanupTask);
    }

    public void releaseLoginLock(String username) {
        if (username != null) {
            activeLoginLocks.remove(username.toLowerCase());
        }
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

        if (plugin.isDatabaseLockdown()) {
            kickPlayer(player, plugin.getServiceUnavailableMessage());
            packetEvent.setCancelled(true);
            return;
        }

        InetSocketAddress address = player.getAddress();
        UUID clientUuid = packet.getUUIDs().readSafely(0);

        boolean floodgateEnabled = plugin.getFloodgateService().isFloodgateInstalled();
        boolean isBedrock = floodgateEnabled && (
                plugin.getFloodgateService().isFloodgateId(clientUuid)
                || isFloodgateChannel(player)
                || (plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().isPendingBedrockLogin(clientUuid, username))
        );

        if (isBedrock) {
            java.util.Optional<net.mappleproject.mappleauth.service.BedrockSyncService.PendingSjbSession> optPending =
                    plugin.getBedrockSyncService() != null ? plugin.getBedrockSyncService().getPendingBedrockLogin(clientUuid, username) : java.util.Optional.empty();

            String finalUsername;
            if (optPending.isPresent()) {
                finalUsername = optPending.get().javaUsername();
                packet.getStrings().write(0, finalUsername);
                plugin.debug("SJB", username + " is LINKED Bedrock player. Injected Java username into START packet: " + finalUsername);
            } else {
                String prefix = plugin.getFloodgateService().getPlayerPrefix();
                if (prefix == null || prefix.isEmpty()) {
                    prefix = ".";
                }
                finalUsername = username.startsWith(prefix) ? username : (prefix + username);
                packet.getStrings().write(0, finalUsername);
                plugin.debug(finalUsername + " is Bedrock player. Injected prefix into START packet.");
            }

            LoginSession session = new LoginSession(finalUsername);
            session.setAccountType(AccountType.BEDROCK);
            session.setAuthenticated(true);
            sessions.put(address, session);
            return;
        }

        LoginSession existingSession = sessions.get(address);
        if (existingSession != null && existingSession.isAuthenticated()) {
            plugin.debug("Passing verified START packet for " + username + " to Paper server.");
            return;
        }

        sessions.remove(address);

        // PRIORITY CHECK 1: Guard against Java collision when Bedrock is in-transit (passing checkpoints)!
        if (plugin.getBedrockSyncService() != null && plugin.getBedrockSyncService().isBedrockLoginInProgress(username)) {
            plugin.getLogger().warning("[SJB Guard] Temporarily blocked incoming Java login for " + username + ": Bedrock login is currently in progress!");
            String kickMsg = "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>Your account is currently logging in from Bedrock Edition.</yellow><newline>" +
                    "<gray>Please wait a few moments for the Bedrock session to finish connecting.</gray>";
            releaseLoginLock(username);
            kickPlayer(player, kickMsg);
            packetEvent.setCancelled(true);
            return;
        }

        // PRIORITY CHECK 2: Rapid Concurrent Login Mutex per Username
        long now = System.currentTimeMillis();
        Long prevLock = activeLoginLocks.putIfAbsent(username.toLowerCase(), now);
        if (prevLock != null && (now - prevLock) < 10000L) {
            plugin.debug("Concurrently blocked rapid login attempt for " + username);
            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                    "<yellow>A login attempt for this account is already in progress.</yellow><newline>" +
                    "<gray>Please wait a few seconds before trying again.</gray>");
            packetEvent.setCancelled(true);
            return;
        }
        activeLoginLocks.put(username.toLowerCase(), now);

        // Tahan paket di processing pipeline ProtocolLib
        packetEvent.getAsyncMarker().incrementProcessingDelay();

        // Query non-blocking database lokal
        plugin.getAuthRepository().findByUsername(username).thenAcceptAsync(optDbPlayer -> {
            try {
                boolean isLockedOfficial = optDbPlayer.isPresent() && 
                        (optDbPlayer.get().isOfficialLocked() || optDbPlayer.get().getAccountType() == AccountType.OFFICIAL);

                if (isLockedOfficial) {
                    boolean isClientClaimingOnline = (clientUuid != null && clientUuid.version() == 4);
                    if (!isClientClaimingOnline) {
                        plugin.debug("Blocked cracked client trying to join locked official account: " + username);
                        String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<gray>The account <b><yellow>{player}</yellow></b> is verified as an <gold><b>Official Microsoft Account</b></gold>.</gray><newline>" +
                                "<white>Please use the official Minecraft launcher to log in.</white>")
                                .replace("{player}", username);
                        kickPlayer(player, kickMsg);
                        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                            packetEvent.setCancelled(true);
                        }
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                        return;
                    }

                    // FAST-PATH: Akun resmi terdaftar, langsung kirim Encryption Request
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
                    plugin.debug("Fast-path encryption sent for locked official player: " + username);

                    synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                        packetEvent.setCancelled(true);
                    }
                    ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    return;
                }

                // Query non-blocking Mojang API jika belum di-lock
                plugin.getMojangService().getOfficialUuid(username).thenAcceptAsync(optMojangUuid -> {
                    try {
                        if (optMojangUuid.isPresent()) {
                            UUID mojangUuid = optMojangUuid.get();
                            boolean isClientClaimingOnline = (clientUuid != null && (clientUuid.equals(mojangUuid) || clientUuid.version() == 4));

                            if (isClientClaimingOnline) {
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
                                plugin.debug(username + " (Official Launcher) is OFFICIAL candidate. Sent Mojang Encryption Request.");

                                synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                                    packetEvent.setCancelled(true);
                                }
                            } else {
                                boolean allowCracked = plugin.getConfig().getBoolean("settings.allow-cracked-on-official-name",
                                        plugin.getConfig().getBoolean("settings.allow-cracked-on-premium-name", true));
                                if (allowCracked) {
                                    LoginSession session = new LoginSession(username);
                                    session.setAccountType(AccountType.CRACK);
                                    session.setAuthenticated(true);
                                    session.setFlaggedCrackedUsingOfficial(true);
                                    sessions.put(address, session);

                                    plugin.getLogger().warning(username + " detected as CRACK launcher using an OFFICIAL username! Proceeding with offline login + ToS Dialog.");
                                } else {
                                    plugin.getLogger().warning(username + " blocked: strict anti-spoofing enabled in config.yml.");
                                    String kickMsg = plugin.getConfig().getString("settings.official-spoof-kick-message",
                                            "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                            "<gray>This account is registered as an <gold><b>Official Mojang / Microsoft Account</b></gold>.</gray><newline>" +
                                            "<white>Please use the official launcher or choose another username.</white>")
                                            .replace("{player}", username);
                                    kickPlayer(player, kickMsg);
                                    synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
                                        packetEvent.setCancelled(true);
                                    }
                                }
                            }
                        } else {
                            LoginSession session = new LoginSession(username);
                            session.setAccountType(AccountType.CRACK);
                            session.setAuthenticated(true);
                            session.setFlaggedCrackedUsingOfficial(false);
                            sessions.put(address, session);

                            plugin.debug(username + " is OFFLINE account. Proceeding with cracked login.");
                        }
                    } catch (Exception e) {
                        plugin.getLogger().log(Level.SEVERE, "Error checking Mojang UUID for " + username, e);
                    } finally {
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    }
                });
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error checking username in database: " + username, e);
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void onEncryptionBegin(PacketEvent packetEvent, Player player) {
        if (plugin.isDatabaseLockdown()) {
            kickPlayer(player, plugin.getServiceUnavailableMessage());
            packetEvent.setCancelled(true);
            return;
        }

        InetSocketAddress address = player.getAddress();
        LoginSession session = sessions.get(address);

        // Batalkan paket respon ini dari server vanilla Paper
        synchronized (packetEvent.getAsyncMarker().getProcessingLock()) {
            packetEvent.setCancelled(true);
        }

        if (session == null || !session.isOfficialCandidate()) {
            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Invalid authentication session.</red>");
            ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            return;
        }

        packetEvent.getAsyncMarker().incrementProcessingDelay();

        SchedulerUtil.runAsync(plugin, () -> {
            try {
                PacketContainer packet = packetEvent.getPacket();
                byte[] encryptedSecret = packet.getByteArrays().read(0);
                byte[] encryptedToken = packet.getByteArrays().read(1);

                // 1. Dekripsi verify token dan verifikasi
                byte[] decryptedToken = EncryptionUtil.decryptRsa(encryptedToken);
                if (!Arrays.equals(session.getVerifyToken(), decryptedToken)) {
                    plugin.getLogger().warning("Token mismatch for " + session.getUsername());
                    kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Handshake verification failed (Token Mismatch).</red>");
                    ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    return;
                }

                // 2. Dekripsi shared secret
                byte[] sharedSecret = EncryptionUtil.decryptRsa(encryptedSecret);
                SecretKey loginKey = new SecretKeySpec(sharedSecret, "AES");

                // 3. Aktifkan enkripsi AES/CFB8 di socket Netty Paper
                Object networkManager = getNetworkManager(player);
                if (networkManager != null) {
                    boolean encOk = enableEncryption(networkManager, loginKey);
                    if (!encOk) {
                        kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline><red>Failed to enable Minecraft network encryption.</red>");
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                        return;
                    }
                }

                // 4. Hitung Minecraft SHA-1 server hash
                String serverHash = EncryptionUtil.computeServerHash("", sharedSecret, EncryptionUtil.getPublicKey());

                // 5. Verifikasi session ke Mojang Session Server secara non-blocking
                String ip = address.getAddress().getHostAddress();
                plugin.getMojangService().verifySession(session.getUsername(), serverHash, ip).thenAcceptAsync(result -> {
                    try {
                        if (result.verified() && result.onlineUuid() != null) {
                            session.setAuthenticated(true);
                            session.setAccountType(AccountType.OFFICIAL);
                            session.setOnlineUuid(result.onlineUuid());
                            session.setExactName(result.exactName());

                            plugin.debug(session.getUsername() + " SUCCESS Mojang verification! Assigning Online UUID: " + result.onlineUuid());

                            if (networkManager != null) {
                                setSpoofedData(networkManager, result.onlineUuid(), result.texturesValue(), result.texturesSignature());
                            }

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

                            PacketContainer fakeStart = new PacketContainer(START);
                            fakeStart.getStrings().write(0, result.exactName() != null ? result.exactName() : session.getUsername());
                            fakeStart.getUUIDs().write(0, result.onlineUuid());
                            ProtocolLibrary.getProtocolManager().receiveClientPacket(player, fakeStart, false);
                        } else {
                            plugin.getLogger().warning("SPOOFING DETECTED! " + session.getUsername() + " failed Mojang session verification.");
                            kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                    "<gray>This account is registered as an <gold><b>Official Mojang / Microsoft Account</b></gold>.</gray><newline>" +
                                    "<white>Please log in using an official Minecraft launcher!</white>");
                        }
                    } catch (Exception e) {
                        plugin.getLogger().log(Level.SEVERE, "Error finalizing Mojang verification for " + session.getUsername(), e);
                        kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                                "<red>An error occurred while processing the Mojang session.</red>");
                    } finally {
                        ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
                    }
                });
            } catch (Exception e) {
                plugin.getLogger().log(Level.SEVERE, "Error verifying encryption response for " + session.getUsername(), e);
                kickPlayer(player, "<gradient:#f5af19:#e17055><b>MappleAuth Security</b></gradient><newline><newline>" +
                        "<red>An error occurred while verifying the Mojang session.</red>");
                ProtocolLibrary.getProtocolManager().getAsynchronousManager().signalPacketTransmission(packetEvent);
            }
        });
    }

    private void kickPlayer(Player player, String reason) {
        try {
            Component component = MiniMessage.miniMessage().deserialize(reason);
            String json = GsonComponentSerializer.gson().serialize(component);
            PacketContainer kickPacket = new PacketContainer(DISCONNECT);
            kickPacket.getChatComponents().write(0, WrappedChatComponent.fromJson(json));
            ProtocolLibrary.getProtocolManager().sendServerPacket(player, kickPacket);
        } catch (Exception ignored) {
        } finally {
            try {
                player.kick(MiniMessage.miniMessage().deserialize(reason));
            } catch (Throwable t) {
                player.kickPlayer(reason);
            }
        }
    }

    private Object getNetworkManager(Player player) {
        if (player == null) return null;
        try {
            if (player.getClass().getName().contains("TemporaryPlayer")) {
                if (INJECTOR_METHOD_ACCESSOR == null) {
                    INJECTOR_METHOD_ACCESSOR = Accessors.getMethodAccessorOrNull(
                            TemporaryPlayerFactory.class, "getInjectorFromPlayer", Player.class
                    );
                }
                if (NETWORK_MANAGER_FIELD_ACCESSOR == null) {
                    NETWORK_MANAGER_FIELD_ACCESSOR = Accessors.getFieldAccessorOrNull(
                            NettyChannelInjector.class, "networkManager", Object.class
                    );
                }
                if (INJECTOR_METHOD_ACCESSOR != null && NETWORK_MANAGER_FIELD_ACCESSOR != null) {
                    Object injector = INJECTOR_METHOD_ACCESSOR.invoke(null, player);
                    if (injector != null) {
                        return NETWORK_MANAGER_FIELD_ACCESSOR.get(injector);
                    }
                }
            } else {
                // Bukkit CraftPlayer (in-game)
                Method getHandleMethod = player.getClass().getMethod("getHandle");
                Object serverPlayer = getHandleMethod.invoke(player);
                Field connectionField = serverPlayer.getClass().getField("connection");
                Object playerConnection = connectionField.get(serverPlayer);
                if (playerConnection != null) {
                    for (Field f : playerConnection.getClass().getDeclaredFields()) {
                        String typeName = f.getType().getSimpleName();
                        if (typeName.equals("Connection") || typeName.equals("NetworkManager")) {
                            f.setAccessible(true);
                            return f.get(playerConnection);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // Silently handle if not obtainable
        }
        return null;
    }

    private boolean enableEncryption(Object networkManager, SecretKey loginKey) {
        try {
            Method cipherMethod = CACHED_CIPHER_METHOD;
            Method secretKeyMethod = CACHED_SECRET_KEY_METHOD;

            if (cipherMethod == null && secretKeyMethod == null) {
                Class<?> current = networkManager.getClass();
                while (current != null && cipherMethod == null && secretKeyMethod == null) {
                    for (Method m : current.getDeclaredMethods()) {
                        Class<?>[] params = m.getParameterTypes();
                        if (params.length == 2 && params[0] == Cipher.class && params[1] == Cipher.class) {
                            cipherMethod = m;
                            cipherMethod.setAccessible(true);
                            CACHED_CIPHER_METHOD = cipherMethod;
                            break;
                        } else if (params.length == 1 && params[0] == SecretKey.class) {
                            secretKeyMethod = m;
                            secretKeyMethod.setAccessible(true);
                            CACHED_SECRET_KEY_METHOD = secretKeyMethod;
                        }
                    }
                    current = current.getSuperclass();
                }
            }

            if (cipherMethod != null) {
                Cipher decryptCipher = Cipher.getInstance("AES/CFB8/NoPadding");
                decryptCipher.init(Cipher.DECRYPT_MODE, loginKey, new IvParameterSpec(loginKey.getEncoded()));

                Cipher encryptCipher = Cipher.getInstance("AES/CFB8/NoPadding");
                encryptCipher.init(Cipher.ENCRYPT_MODE, loginKey, new IvParameterSpec(loginKey.getEncoded()));

                cipherMethod.invoke(networkManager, decryptCipher, encryptCipher);
                plugin.debug("Successfully enabled AES/CFB8 encryption on connection (" + cipherMethod.getName() + ").");
                return true;
            } else if (secretKeyMethod != null) {
                secretKeyMethod.invoke(networkManager, loginKey);
                plugin.debug("Successfully enabled encryption via SecretKey method: " + secretKeyMethod.getName());
                return true;
            } else {
                plugin.getLogger().severe("Could not find any encryption method on " + networkManager.getClass().getName());
                return false;
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "Failed to enable AES/CFB8 encryption on networkManager", e);
            return false;
        }
    }

    private void setSpoofedData(Object networkManager, UUID officialUuid, String textureValue, String textureSignature) {
        if (networkManager == null || officialUuid == null) return;
        try {
            Field uuidField = CACHED_SPOOFED_UUID_FIELD;
            if (uuidField == null) {
                Class<?> clazz = networkManager.getClass();
                while (clazz != null && uuidField == null) {
                    try {
                        uuidField = clazz.getDeclaredField("spoofedUUID");
                        uuidField.setAccessible(true);
                        CACHED_SPOOFED_UUID_FIELD = uuidField;
                    } catch (NoSuchFieldException ignored) {
                        clazz = clazz.getSuperclass();
                    }
                }
            }
            if (uuidField != null) {
                uuidField.set(networkManager, officialUuid);
                plugin.debug("Successfully set spoofedUUID: " + officialUuid);
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Failed to set spoofedUUID on networkManager", e);
        }

        if (textureValue != null) {
            try {
                Field profileField = CACHED_SPOOFED_PROFILE_FIELD;
                if (profileField == null) {
                    Class<?> clazz = networkManager.getClass();
                    while (clazz != null && profileField == null) {
                        try {
                            profileField = clazz.getDeclaredField("spoofedProfile");
                            profileField.setAccessible(true);
                            CACHED_SPOOFED_PROFILE_FIELD = profileField;
                        } catch (NoSuchFieldException ignored) {
                            clazz = clazz.getSuperclass();
                        }
                    }
                }
                if (profileField != null) {
                    if (CACHED_PROPERTY_CLASS == null) {
                        CACHED_PROPERTY_CLASS = Class.forName("com.mojang.authlib.properties.Property");
                        CACHED_PROP_CONST_3 = CACHED_PROPERTY_CLASS.getConstructor(String.class, String.class, String.class);
                        CACHED_PROP_CONST_2 = CACHED_PROPERTY_CLASS.getConstructor(String.class, String.class);
                    }
                    Object prop = (textureSignature != null)
                            ? CACHED_PROP_CONST_3.newInstance("textures", textureValue, textureSignature)
                            : CACHED_PROP_CONST_2.newInstance("textures", textureValue);

                    Object array = java.lang.reflect.Array.newInstance(CACHED_PROPERTY_CLASS, 1);
                    java.lang.reflect.Array.set(array, 0, prop);
                    profileField.set(networkManager, array);
                    plugin.debug("Successfully set spoofedProfile skin textures for " + officialUuid);
                }
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Failed to set spoofedProfile on networkManager", e);
            }
        }
    }

    public LoginSession getSession(InetSocketAddress address) {
        return sessions.get(address);
    }

    public void removeSession(InetSocketAddress address) {
        if (address != null) {
            sessions.remove(address);
        }
    }

    public boolean isFloodgateChannel(Player player) {
        if (!plugin.getFloodgateService().isFloodgateInstalled()) {
            return false;
        }
        Object networkManager = getNetworkManager(player);
        if (networkManager == null) return false;
        try {
            Field channelField = CACHED_CHANNEL_FIELD;
            if (channelField == null) {
                Class<?> clazz = networkManager.getClass();
                while (clazz != null && channelField == null) {
                    try {
                        channelField = clazz.getDeclaredField("channel");
                        channelField.setAccessible(true);
                        CACHED_CHANNEL_FIELD = channelField;
                    } catch (NoSuchFieldException ignored) {
                        clazz = clazz.getSuperclass();
                    }
                }
            }
            if (channelField != null) {
                io.netty.channel.Channel ch = (io.netty.channel.Channel) channelField.get(networkManager);
                if (ch != null) {
                    for (String name : ch.pipeline().names()) {
                        if (name.toLowerCase().contains("floodgate")) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }
}



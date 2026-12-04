package net.mappleproject.mappleauth.protocol;

import com.comphenix.protocol.injector.netty.channel.NettyChannelInjector;
import com.comphenix.protocol.injector.temporary.TemporaryPlayerFactory;
import com.comphenix.protocol.reflect.accessors.Accessors;
import com.comphenix.protocol.reflect.accessors.FieldAccessor;
import com.comphenix.protocol.reflect.accessors.MethodAccessor;
import io.netty.channel.Channel;
import net.mappleproject.mappleauth.MappleAuth;
import org.bukkit.entity.Player;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

/**
 * Multi-version reflection adapter isolating Paper/Mojang Connection internals
 * across Paper 1.21.6 through unobfuscated 26.x releases.
 */
public final class ConnectionReflectionAdapter {

    private static volatile MethodAccessor injectorMethodAccessor;
    private static volatile FieldAccessor networkManagerFieldAccessor;

    private static final Map<Class<?>, Method> CIPHER_METHODS = new ConcurrentHashMap<>();
    private static final Map<Class<?>, Method> SECRET_KEY_METHODS = new ConcurrentHashMap<>();
    private static final Map<Class<?>, Field> SPOOFED_UUID_FIELDS = new ConcurrentHashMap<>();
    private static final Map<Class<?>, Field> SPOOFED_PROFILE_FIELDS = new ConcurrentHashMap<>();
    private static final Map<Class<?>, Field> CHANNEL_FIELDS = new ConcurrentHashMap<>();

    private static volatile Class<?> cachedPropertyClass;
    private static volatile Constructor<?> cachedPropConst3;
    private static volatile Constructor<?> cachedPropConst2;

    private ConnectionReflectionAdapter() {}

    public static Object getNetworkManager(Player player) {
        if (player == null) return null;
        try {
            if (player.getClass().getName().contains("TemporaryPlayer")) {
                if (injectorMethodAccessor == null) {
                    injectorMethodAccessor = Accessors.getMethodAccessorOrNull(
                            TemporaryPlayerFactory.class, "getInjectorFromPlayer", Player.class
                    );
                }
                if (networkManagerFieldAccessor == null) {
                    networkManagerFieldAccessor = Accessors.getFieldAccessorOrNull(
                            NettyChannelInjector.class, "networkManager", Object.class
                    );
                }
                if (injectorMethodAccessor != null && networkManagerFieldAccessor != null) {
                    Object injector = injectorMethodAccessor.invoke(null, player);
                    if (injector != null) {
                        return networkManagerFieldAccessor.get(injector);
                    }
                }
            } else {
                Method getHandleMethod = player.getClass().getMethod("getHandle");
                Object serverPlayer = getHandleMethod.invoke(player);
                Field connectionField = findField(serverPlayer.getClass(), "connection");
                Object playerConnection = connectionField != null ? connectionField.get(serverPlayer) : null;
                if (playerConnection != null) {
                    return findConnectionFieldValue(playerConnection);
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Object findConnectionFieldValue(Object playerConnection) throws IllegalAccessException {
        Class<?> current = playerConnection.getClass();
        while (current != null) {
            for (Field f : current.getDeclaredFields()) {
                String typeName = f.getType().getSimpleName();
                if (typeName.equals("Connection") || typeName.equals("NetworkManager")) {
                    f.setAccessible(true);
                    return f.get(playerConnection);
                }
            }
            current = current.getSuperclass();
        }
        return null;
    }

    public static boolean enableEncryption(Object networkManager, SecretKey loginKey, MappleAuth plugin) {
        if (networkManager == null || loginKey == null) return false;
        Class<?> type = networkManager.getClass();
        try {
            Method cipherMethod = CIPHER_METHODS.get(type);
            Method secretKeyMethod = SECRET_KEY_METHODS.get(type);

            if (cipherMethod == null && secretKeyMethod == null) {
                Class<?> current = type;
                while (current != null && cipherMethod == null && secretKeyMethod == null) {
                    for (Method m : current.getDeclaredMethods()) {
                        Class<?>[] params = m.getParameterTypes();
                        if (params.length == 2 && params[0] == Cipher.class && params[1] == Cipher.class) {
                            cipherMethod = m;
                            cipherMethod.setAccessible(true);
                            CIPHER_METHODS.put(type, cipherMethod);
                            break;
                        } else if (params.length == 1 && params[0] == SecretKey.class) {
                            secretKeyMethod = m;
                            secretKeyMethod.setAccessible(true);
                            SECRET_KEY_METHODS.put(type, secretKeyMethod);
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
                if (plugin != null) {
                    plugin.debug("Enabled AES/CFB8 encryption (" + cipherMethod.getName() + ").");
                }
                return true;
            } else if (secretKeyMethod != null) {
                secretKeyMethod.invoke(networkManager, loginKey);
                if (plugin != null) {
                    plugin.debug("Enabled encryption via SecretKey (" + secretKeyMethod.getName() + ").");
                }
                return true;
            } else if (plugin != null) {
                plugin.getLogger().severe("Could not find encryption method on " + type.getName());
            }
        } catch (Exception e) {
            if (plugin != null) {
                plugin.getLogger().log(Level.SEVERE, "Failed to enable AES/CFB8 encryption on connection", e);
            }
        }
        return false;
    }

    public static void setSpoofedData(Object networkManager, UUID officialUuid, String textureValue, String textureSignature, MappleAuth plugin) {
        if (networkManager == null || officialUuid == null) return;
        Class<?> type = networkManager.getClass();

        try {
            Field uuidField = SPOOFED_UUID_FIELDS.computeIfAbsent(type, k -> findField(k, "spoofedUUID"));
            if (uuidField != null) {
                uuidField.set(networkManager, officialUuid);
                if (plugin != null) {
                    plugin.debug("Set spoofedUUID: " + officialUuid);
                }
            }
        } catch (Exception e) {
            if (plugin != null) {
                plugin.getLogger().log(Level.WARNING, "Failed to set spoofedUUID on connection", e);
            }
        }

        if (textureValue != null) {
            try {
                Field profileField = SPOOFED_PROFILE_FIELDS.computeIfAbsent(type, k -> findField(k, "spoofedProfile"));
                if (profileField != null) {
                    if (cachedPropertyClass == null) {
                        cachedPropertyClass = Class.forName("com.mojang.authlib.properties.Property");
                        cachedPropConst3 = cachedPropertyClass.getConstructor(String.class, String.class, String.class);
                        cachedPropConst2 = cachedPropertyClass.getConstructor(String.class, String.class);
                    }
                    Object prop = (textureSignature != null)
                            ? cachedPropConst3.newInstance("textures", textureValue, textureSignature)
                            : cachedPropConst2.newInstance("textures", textureValue);

                    Object array = Array.newInstance(cachedPropertyClass, 1);
                    Array.set(array, 0, prop);
                    profileField.set(networkManager, array);
                    if (plugin != null) {
                        plugin.debug("Set spoofedProfile textures for " + officialUuid);
                    }
                }
            } catch (Exception e) {
                if (plugin != null) {
                    plugin.getLogger().log(Level.WARNING, "Failed to set spoofedProfile on connection", e);
                }
            }
        }
    }

    public static boolean isFloodgateChannel(Player player) {
        Object networkManager = getNetworkManager(player);
        if (networkManager == null) return false;
        try {
            Field channelField = CHANNEL_FIELDS.computeIfAbsent(networkManager.getClass(), k -> findField(k, "channel"));
            if (channelField != null) {
                Channel ch = (Channel) channelField.get(networkManager);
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

    private static Field findField(Class<?> root, String fieldName) {
        Class<?> clazz = root;
        while (clazz != null) {
            try {
                Field f = clazz.getDeclaredField(fieldName);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException ignored) {
                clazz = clazz.getSuperclass();
            }
        }
        return null;
    }
}

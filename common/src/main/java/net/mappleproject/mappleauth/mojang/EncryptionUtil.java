package net.mappleproject.mappleauth.mojang;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Random;

public final class EncryptionUtil {

    private static final KeyPair RSA_KEY_PAIR;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    static {
        try {
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
            keyGen.initialize(1024);
            RSA_KEY_PAIR = keyGen.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private EncryptionUtil() {}

    public static KeyPair getRsaKeyPair() {
        return RSA_KEY_PAIR;
    }

    public static PublicKey getPublicKey() {
        return RSA_KEY_PAIR.getPublic();
    }

    public static PrivateKey getPrivateKey() {
        return RSA_KEY_PAIR.getPrivate();
    }

    public static byte[] generateVerifyToken() {
        byte[] token = new byte[4];
        SECURE_RANDOM.nextBytes(token);
        return token;
    }

    public static byte[] decryptRsa(byte[] data) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.DECRYPT_MODE, getPrivateKey());
        return cipher.doFinal(data);
    }

    /**
     * Menghitung Minecraft two's-complement SHA-1 server hash
     * Digunakan untuk verifikasi ke endpoint Mojang sessionserver hasJoined.
     */
    public static String computeServerHash(String serverId, byte[] sharedSecret, PublicKey publicKey) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-1");
            digest.update(serverId.getBytes(StandardCharsets.ISO_8859_1));
            digest.update(sharedSecret);
            digest.update(publicKey.getEncoded());
            byte[] hashBytes = digest.digest();
            return new BigInteger(hashBytes).toString(16);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-1 algorithm not available", e);
        }
    }

    public static Cipher createAesCipher(int mode, byte[] sharedSecret) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/CFB8/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(sharedSecret, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(sharedSecret);
        cipher.init(mode, keySpec, ivSpec);
        return cipher;
    }
}

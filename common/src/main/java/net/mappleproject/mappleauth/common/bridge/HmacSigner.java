package net.mappleproject.mappleauth.common.bridge;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Signs and verifies Proxy-to-Backend plugin messages using HMAC-SHA256
 * with constant-time digest equality.
 */
public final class HmacSigner {

    private static final String ALGORITHM = "HmacSHA256";
    private final SecretKeySpec keySpec;

    public HmacSigner(String sharedSecret) {
        if (!isValidSecret(sharedSecret)) {
            throw new IllegalArgumentException(
                    "proxy.bridge.shared-secret must be at least " + BridgeConstants.MIN_SECRET_LENGTH + " characters"
            );
        }
        byte[] keyBytes = sharedSecret.trim().getBytes(StandardCharsets.UTF_8);
        this.keySpec = new SecretKeySpec(keyBytes, ALGORITHM);
    }

    public static boolean isValidSecret(String secret) {
        return secret != null && secret.trim().length() >= BridgeConstants.MIN_SECRET_LENGTH;
    }

    public byte[] sign(byte[] data) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(keySpec);
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("Failed computing HMAC-SHA256", e);
        }
    }

    public boolean verify(byte[] data, byte[] signature) {
        if (data == null || signature == null || signature.length != BridgeConstants.HMAC_LENGTH_BYTES) {
            return false;
        }
        byte[] expected = sign(data);
        return MessageDigest.isEqual(expected, signature);
    }
}

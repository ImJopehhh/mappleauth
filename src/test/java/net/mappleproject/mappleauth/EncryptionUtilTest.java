package net.mappleproject.mappleauth;

import net.mappleproject.mappleauth.model.AccountType;
import net.mappleproject.mappleauth.mojang.EncryptionUtil;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.security.PublicKey;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class EncryptionUtilTest {

    @Test
    void testRsaKeyPairGenerated() {
        assertNotNull(EncryptionUtil.getRsaKeyPair());
        assertNotNull(EncryptionUtil.getPublicKey());
        assertNotNull(EncryptionUtil.getPrivateKey());
    }

    @Test
    void testVerifyTokenLength() {
        byte[] token1 = EncryptionUtil.generateVerifyToken();
        byte[] token2 = EncryptionUtil.generateVerifyToken();
        assertEquals(4, token1.length);
        assertEquals(4, token2.length);
        assertFalse(Arrays.equals(token1, token2), "Random verify tokens should differ");
    }

    @Test
    void testRsaEncryptionDecryption() throws Exception {
        byte[] original = "MappleAuth-Secret".getBytes();
        
        Cipher encryptCipher = Cipher.getInstance("RSA");
        encryptCipher.init(Cipher.ENCRYPT_MODE, EncryptionUtil.getPublicKey());
        byte[] encrypted = encryptCipher.doFinal(original);

        byte[] decrypted = EncryptionUtil.decryptRsa(encrypted);
        assertArrayEquals(original, decrypted);
    }

    @Test
    void testComputeServerHash() {
        PublicKey publicKey = EncryptionUtil.getPublicKey();
        byte[] sharedSecret = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        String hash = EncryptionUtil.computeServerHash("", sharedSecret, publicKey);
        assertNotNull(hash);
        assertFalse(hash.isEmpty());
    }

    @Test
    void testAccountTypeParsing() {
        assertEquals(AccountType.OFFICIAL, AccountType.fromString("OFFICIAL"));
        assertEquals(AccountType.OFFICIAL, AccountType.fromString("official"));
        assertEquals(AccountType.OFFICIAL, AccountType.fromString("PREMIUM"));
        assertEquals(AccountType.OFFICIAL, AccountType.fromString("premium"));
        assertEquals(AccountType.CRACK, AccountType.fromString("CRACK"));
        assertEquals(AccountType.CRACK, AccountType.fromString("crack"));
        assertEquals(AccountType.CRACK, AccountType.fromString("UNKNOWN"));
        assertEquals(AccountType.CRACK, AccountType.fromString(null));
    }
}

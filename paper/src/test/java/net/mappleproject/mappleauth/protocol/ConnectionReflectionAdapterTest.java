package net.mappleproject.mappleauth.protocol;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ConnectionReflectionAdapterTest {

    static class CipherConnection {
        boolean cipherCalled = false;
        UUID spoofedUUID;

        public void setEncryptionKey(Cipher decrypt, Cipher encrypt) {
            if (decrypt != null && encrypt != null) {
                cipherCalled = true;
            }
        }
    }

    static class SecretKeySubConnection extends SecretKeyBaseConnection {
        UUID spoofedUUID;
    }

    static class SecretKeyBaseConnection {
        boolean secretKeyCalled = false;

        protected void setEncryptionKey(SecretKey key) {
            if (key != null) {
                secretKeyCalled = true;
            }
        }
    }

    @Test
    void enablesEncryptionUsingDualCipherOrSingleSecretKeyMethod() {
        SecretKey key = new SecretKeySpec(new byte[16], "AES");

        CipherConnection cipherConn = new CipherConnection();
        assertTrue(ConnectionReflectionAdapter.enableEncryption(cipherConn, key, null));
        assertTrue(cipherConn.cipherCalled);

        SecretKeySubConnection subConn = new SecretKeySubConnection();
        assertTrue(ConnectionReflectionAdapter.enableEncryption(subConn, key, null));
        assertTrue(subConn.secretKeyCalled);
    }

    @Test
    void injectsSpoofedUuidAcrossVersions() {
        UUID officialUuid = UUID.randomUUID();
        CipherConnection conn = new CipherConnection();
        ConnectionReflectionAdapter.setSpoofedData(conn, officialUuid, null, null, null);
        assertEquals(officialUuid, conn.spoofedUUID);
    }
}

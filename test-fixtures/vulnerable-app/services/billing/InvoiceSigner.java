// INTENTIONALLY VULNERABLE. Test data for QrypSol.
package com.example.billing;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.SSLContext;

public final class InvoiceSigner {
    private static final String KEY_TYPE = "RSA";

    /* MessageDigest.getInstance("MD5") was removed from this block. */
    static KeyPair signingKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_TYPE);
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    static KeyPair deviceKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    static byte[] sign(PrivateKey key, byte[] invoice) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(key);
        signature.update(invoice);
        return signature.sign();
    }

    static byte[] cacheKey(byte[] invoice) throws Exception {
        return MessageDigest.getInstance("MD5").digest(invoice);
    }

    static byte[] encryptCard(SecretKey key, byte[] card) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(card);
    }

    static byte[] encryptLegacy(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    static byte[] encryptNote(SecretKey key, byte[] nonce, byte[] note) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(note);
    }

    static SSLContext bankConnection() throws Exception {
        return SSLContext.getInstance("TLSv1.1");
    }
}

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKeyFactory;
import org.apache.commons.codec.digest.DigestUtils;

/*
 * Zayıf özet (CWE-328: MD5, SHA-1) ve zayıf şifreleme (CWE-327: DES, 3DES, RC4, ECB kipi)
 * örnekleri. Etiket, algoritmanın seçildiği satırdadır. Her VULN'ün yanında güçlü
 * algoritmalı bir SAFE ikizi var.
 */
public class CryptoCases {

    private static final String LEGACY_DIGEST = "MD5";
    private static final String MODERN_DIGEST = "SHA-256";

    public byte[] fingerprint(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // VULN CWE-328
        return md.digest(data);
    }

    public byte[] fingerprintSafe(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // SAFE
        return md.digest(data);
    }

    public byte[] legacyChecksum(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data); // VULN CWE-328
    }

    public byte[] configuredDigest(byte[] data) throws Exception {
        return MessageDigest.getInstance(LEGACY_DIGEST).digest(data); // VULN CWE-328
    }

    public byte[] configuredDigestSafe(byte[] data) throws Exception {
        return MessageDigest.getInstance(MODERN_DIGEST).digest(data); // SAFE
    }

    public String commonsDigest(String text) {
        return DigestUtils.md5Hex(text); // VULN CWE-328
    }

    public String commonsDigestSafe(String text) {
        return DigestUtils.sha256Hex(text); // SAFE
    }

    public Cipher desCipher() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding"); // VULN CWE-327
    }

    public Cipher tripleDesCipher() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding"); // VULN CWE-327
    }

    public Cipher streamCipher() throws Exception {
        return Cipher.getInstance("RC4"); // VULN CWE-327
    }

    public Cipher aesEcb() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding"); // VULN CWE-327
    }

    // Kip yazılmazsa sağlayıcı ECB kullanır
    public Cipher aesDefaultMode() throws Exception {
        return Cipher.getInstance("AES"); // VULN CWE-327
    }

    public Cipher aesGcm() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding"); // SAFE
    }

    // RSA'da "ECB" blok kipi değil, sadece ad
    public Cipher rsaOaep() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // SAFE
    }

    public KeyGenerator desKey() throws Exception {
        return KeyGenerator.getInstance("DES"); // VULN CWE-327
    }

    public KeyGenerator aesKey() throws Exception {
        return KeyGenerator.getInstance("AES"); // SAFE
    }

    public SecretKeyFactory passwordKeyFactory() throws Exception {
        return SecretKeyFactory.getInstance("PBEWithMD5AndDES"); // VULN CWE-327
    }

    public SecretKeyFactory passwordKeyFactorySafe() throws Exception {
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); // SAFE
    }
}

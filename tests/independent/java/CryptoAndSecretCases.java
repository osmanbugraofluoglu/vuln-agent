import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoAndSecretCases {

    private static final String DB_PASSWORD = "SuperSecretDbPassword123!"; // VULN CWE-798

    public String getDatabasePasswordSafe() {
        String pwd = System.getenv("DB_PASSWORD"); // SAFE
        return pwd != null ? pwd : "";
    }

    public boolean checkAdminTokenUnsafe(String token) {
        return token != null && token.equals("HardcodedAdminToken_9988"); // VULN CWE-798
    }

    public boolean checkAdminTokenSafe(String token) {
        String expected = System.getenv("ADMIN_TOKEN"); // SAFE
        return token != null && token.equals(expected);
    }

    public byte[] hashWithMd5(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // VULN CWE-328
        return md.digest(input.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] hashWithSha1(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // VULN CWE-328
        return md.digest(input.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] hashWithSha256Safe(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256"); // SAFE
        return md.digest(input.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] encryptWithDes(byte[] data, byte[] keyBytes) throws Exception {
        SecretKeySpec key = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES"); // VULN CWE-327
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public byte[] encryptWithAesEcb(byte[] data, byte[] keyBytes) throws Exception {
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // VULN CWE-327
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public byte[] encryptWithAesGcmSafe(byte[] data, byte[] keyBytes, byte[] iv) throws Exception {
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // SAFE
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(data);
    }

    public String generateResetCodeUnsafe() {
        Random random = new Random();
        int code = random.nextInt(900000) + 100000; // VULN CWE-330
        return String.valueOf(code);
    }

    public String generateResetCodeSafe() {
        SecureRandom secureRandom = new SecureRandom();
        int code = secureRandom.nextInt(900000) + 100000; // SAFE
        return String.valueOf(code);
    }
}

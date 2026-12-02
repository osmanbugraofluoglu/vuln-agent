import java.net.PasswordAuthentication;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.DriverManager;
import java.util.Base64;
import javax.crypto.spec.SecretKeySpec;

/*
 * Sabit metnin parola argümanına (CWE-798) ve sabit baytların kripto anahtarına (CWE-321) gitmesi.
 */
public class FixedCredentialCases {

    private static final byte[] FIXED = {0x10, 0x22, 0x37, 0x41};

    public void connection(String url) throws Exception {
        String data = "Winter-2207!";
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
    }

    public void authentication() {
        String data = null;
        data = "Summer-1177!";
        new PasswordAuthentication("svc", data.toCharArray()); // VULN CWE-798
    }

    public void urlText() throws Exception {
        String data = "Spring-5512!";
        DriverManager.getConnection("jdbc:x://db?user=a&password=" + data); // VULN CWE-798
    }

    public void viaParameter(String url) throws Exception {
        connect(url, "Autumn-8812!");
    }

    private void connect(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
    }

    public void environment(String url) throws Exception {
        String data = System.getenv("DB_PW");
        DriverManager.getConnection(url, "svc", data); // SAFE
        DriverManager.getConnection("jdbc:x://db?password=" + data); // SAFE
    }

    public void parameterOnly(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // SAFE
    }

    public void keyText() {
        new SecretKeySpec("0123456789abcdef".getBytes(StandardCharsets.UTF_8), "AES"); // VULN CWE-321
    }

    public void keyVariable() {
        String data = "0123456789abcdef";
        byte[] bytes = data.getBytes();
        SecretKeySpec k = new SecretKeySpec(bytes, "AES"); // VULN CWE-321
    }

    public void keyField() {
        new SecretKeySpec(FIXED, "AES"); // VULN CWE-321
    }

    public void keyBase64() {
        new SecretKeySpec(Base64.getDecoder().decode("MDEyMzQ1Njc4OWFiY2RlZg=="), "AES"); // VULN CWE-321
    }

    public void keyRandom() {
        byte[] bytes = new byte[16];
        new SecureRandom().nextBytes(bytes);
        new SecretKeySpec(bytes, "AES"); // SAFE
    }

    public void keyLoaded(byte[] bytes) {
        new SecretKeySpec(bytes, "AES"); // SAFE
        new SecretKeySpec(System.getenv("APP_KEY").getBytes(), "AES"); // SAFE
    }
}

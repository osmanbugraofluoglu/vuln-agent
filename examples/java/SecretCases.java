import java.net.PasswordAuthentication;
import java.sql.Connection;
import java.sql.DriverManager;

/*
 * Kodda gömülü şifre / anahtar / token (CWE-798) örnekleri. Etiket, sabit metnin yazıldığı
 * satırdadır. Her VULN'ün yanında ona benzeyen bir SAFE ikizi var: değer ortamdan /
 * yapılandırmadan geliyor ya da sabit metin bir şifre değil (başlık adı, parametre adı).
 */
public class SecretCases {

    private static final String DB_PASSWORD = "Sup3rS3cret!"; // VULN CWE-798
    private static final String DB_PASSWORD_FROM_ENV = System.getenv("DB_PASSWORD"); // SAFE

    private static final String API_KEY = "sk_live_51HxQ2abcdEFGH"; // VULN CWE-798
    private static final String API_KEY_HEADER = "X-Api-Key"; // SAFE

    private String authToken = "eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl"; // VULN CWE-798
    private String refreshToken = ""; // SAFE

    // Bağlantı kurulurken şifre sabit veriliyor
    public Connection openReportDb(String url) throws Exception {
        return DriverManager.getConnection(url, "report", "rep0rt-2024"); // VULN CWE-798
    }

    public Connection openReportDbSafe(String url) throws Exception {
        return DriverManager.getConnection(url, System.getenv("DB_USER"), System.getenv("DB_PASS")); // SAFE
    }

    // Şifre bağlantı adresinin içinde
    public String archiveUrl() {
        String url = "jdbc:mysql://db:3306/archive?user=app&password=hunter2"; // VULN CWE-798
        return url;
    }

    public String archiveUrlSafe(String dbPass) {
        String url = "jdbc:mysql://db:3306/archive?user=app&password=" + dbPass; // SAFE
        return url;
    }

    // Gelen şifre sabit bir metinle karşılaştırılıyor (arka kapı)
    public boolean isMaintenanceLogin(String password) {
        return password.equals("letmein"); // VULN CWE-798
    }

    public boolean isMaintenanceLoginSafe(String password, String storedDigest) {
        return digestOf(password).equals(storedDigest); // SAFE
    }

    public PasswordAuthentication proxyLogin() {
        String proxyPassword = "pr0xy!pass"; // VULN CWE-798
        return new PasswordAuthentication("proxy", proxyPassword.toCharArray());
    }

    public PasswordAuthentication proxyLoginSafe() {
        String proxyPassword = System.getenv("PROXY_PASS"); // SAFE
        return new PasswordAuthentication("proxy", proxyPassword.toCharArray());
    }

    private String digestOf(String s) {
        return Integer.toHexString(s.hashCode());
    }
}

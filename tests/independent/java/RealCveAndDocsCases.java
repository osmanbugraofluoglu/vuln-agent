import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.logging.Logger;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

@RestController
@RequestMapping("/cve")
public class RealCveAndDocsCases {

    private static final Logger LOG = Logger.getLogger(RealCveAndDocsCases.class.getName());
    private static final String BASE_DIR = "/var/www/uploads";
    private static final String LEGACY_API_KEY = "AKIAIOSFODNN7EXAMPLEKEY99"; // VULN CWE-798
    private static final List<String> TRUSTED_DOMAINS = List.of("api.github.com", "cve.org");

    // MITRE CWE-89 Official Documentation Example: Concatenated userId in SQL query
    public String mitreSqlInjectionUnsafe(Connection conn, HttpServletRequest request) throws Exception {
        String userId = request.getParameter("userId");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM accounts WHERE custID='" + userId + "'"); // VULN CWE-89
        return rs.next() ? rs.getString(1) : "";
    }

    // MITRE CWE-89 Safe Remediation: PreparedStatement with bind parameter
    public String mitreSqlInjectionSafe(Connection conn, HttpServletRequest request) throws Exception {
        String userId = request.getParameter("userId");
        PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM accounts WHERE custID = ?"); // SAFE
        pstmt.setString(1, userId);
        ResultSet rs = pstmt.executeQuery();
        return rs.next() ? rs.getString(1) : "";
    }

    // MITRE CWE-78 Official Documentation Example: OS command built from system property / request
    public void mitreCommandInjectionUnsafe(HttpServletRequest request) throws Exception {
        String script = request.getParameter("script");
        Runtime rt = Runtime.getRuntime();
        rt.exec("/bin/sh -c /home/user/scripts/" + script); // VULN CWE-78
    }

    // MITRE CWE-78 Safe Remediation: Argument array without shell invocation
    public void mitreCommandInjectionSafe(HttpServletRequest request) throws Exception {
        String script = request.getParameter("script");
        if (!script.matches("^[a-zA-Z0-9_-]{1,32}\\.sh$")) {
            throw new IllegalArgumentException("Invalid script name");
        }
        Runtime.getRuntime().exec(new String[]{"/home/user/scripts/" + script}); // SAFE
    }

    // CVE-2021-29425 Inspired (Apache Commons IO Path Traversal): Naive "../" removal bypassable with "....//"
    @GetMapping("/download/unsafe")
    public byte[] commonsIoTraversalBypass(@RequestParam String fileName) throws Exception {
        String filtered = fileName.replace("../", "");
        File target = new File(BASE_DIR, filtered);
        return Files.readAllBytes(target.toPath()); // VULN CWE-22
    }

    // Canonical Path Boundary Check (OWASP Path Traversal Prevention)
    @GetMapping("/download/safe")
    public byte[] canonicalPathSafe(@RequestParam String fileName) throws Exception {
        Path base = Paths.get(BASE_DIR).toAbsolutePath().normalize();
        Path resolved = base.resolve(fileName).normalize();
        if (!resolved.startsWith(base)) {
            throw new SecurityException("Path escape attempt");
        }
        return Files.readAllBytes(resolved); // SAFE
    }

    // OWASP XXE Prevention Cheat Sheet: Default DocumentBuilderFactory allows external entities
    @PostMapping("/xml/owasp-unsafe")
    public String owaspXxeUnsafe(@RequestParam String xmlBody) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = dbf.newDocumentBuilder();
        Document doc = builder.parse(new InputSource(new StringReader(xmlBody))); // VULN CWE-611
        return doc.getDocumentElement().getTextContent();
    }

    // OWASP XXE Prevention Cheat Sheet: Disallowing DOCTYPE declarations completely
    @PostMapping("/xml/owasp-safe")
    public String owaspXxeSafe(@RequestParam String xmlBody) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        DocumentBuilder builder = dbf.newDocumentBuilder();
        Document doc = builder.parse(new InputSource(new StringReader(xmlBody))); // SAFE
        return doc.getDocumentElement().getTextContent();
    }

    // Real-World Java Deserialization Advisory (CWE-502): Reading arbitrary serialized object from Base64 cookie/param
    @PostMapping("/session/restore-unsafe")
    public String deserializeSessionUnsafe(@RequestParam String sessionBlob) throws Exception {
        byte[] data = Base64.getDecoder().decode(sessionBlob);
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data));
        Object sessionObj = in.readObject(); // VULN CWE-502
        return sessionObj.toString();
    }

    // JEP 290 ObjectInputFilter Safe Deserialization
    @PostMapping("/session/restore-safe")
    public String deserializeSessionSafe(@RequestParam String sessionBlob) throws Exception {
        byte[] data = Base64.getDecoder().decode(sessionBlob);
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data));
        in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.lang.String;java.util.HashMap;!*"));
        Object sessionObj = in.readObject(); // SAFE
        return sessionObj.toString();
    }

    // Webhook SSRF Advisory (CWE-918): Fetching arbitrary callback URL supplied by client
    @GetMapping("/webhook/ping-unsafe")
    public int webhookSsrfUnsafe(@RequestParam String callbackUrl) throws Exception {
        URL url = new URL(callbackUrl);
        HttpURLConnection connection = (HttpURLConnection) url.openConnection(); // VULN CWE-918
        return connection.getResponseCode();
    }

    // Allow-listed Domain SSRF Remediation
    @GetMapping("/webhook/ping-safe")
    public int webhookSsrfSafe(@RequestParam String callbackUrl) throws Exception {
        URI uri = new URI(callbackUrl);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || !TRUSTED_DOMAINS.contains(uri.getHost())) {
            throw new SecurityException("Untrusted webhook host");
        }
        HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection(); // SAFE
        return connection.getResponseCode();
    }

    // OWASP Unvalidated Redirects (CWE-601)
    @GetMapping("/auth/sso-redirect-unsafe")
    public void ssoRedirectUnsafe(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String returnTo = req.getParameter("returnTo");
        resp.sendRedirect(returnTo); // VULN CWE-601
    }

    // OWASP Safe Local Redirect via Host Allow-list
    @GetMapping("/auth/sso-redirect-safe")
    public void ssoRedirectSafe(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String returnTo = req.getParameter("returnTo");
        URI uri = new URI(returnTo);
        if (uri.getHost() != null && !TRUSTED_DOMAINS.contains(uri.getHost())) {
            resp.sendError(403);
            return;
        }
        resp.sendRedirect(returnTo); // SAFE
    }

    // CWE-117 Log Forging via Unsanitized HTTP User-Agent Header
    @GetMapping("/audit/visit-unsafe")
    public void logHeaderUnsafe(@RequestHeader("User-Agent") String userAgent) {
        LOG.info("Incoming client User-Agent: " + userAgent); // VULN CWE-117
    }

    // CWE-117 Safe Logging with CRLF Stripping
    @GetMapping("/audit/visit-safe")
    public void logHeaderSafe(@RequestHeader("User-Agent") String userAgent) {
        String safeAgent = userAgent.replace("\r", "_").replace("\n", "_");
        LOG.info("Incoming client User-Agent: " + safeAgent); // SAFE
    }

    // OWASP Cryptographic Storage Cheat Sheet: Weak MD5 & ECB & Predictable Random
    public byte[] legacyCryptoUnsafe(byte[] plain, byte[] key) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5"); // VULN CWE-328
        byte[] digest = md5.digest(plain);
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // VULN CWE-327
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        Random r = new Random();
        int nonce = r.nextInt(); // VULN CWE-330
        return cipher.doFinal(digest);
    }

    // OWASP Modern Cryptography Remediation: SHA-256, AES-GCM, SecureRandom
    public byte[] modernCryptoSafe(byte[] plain, byte[] key, byte[] iv) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256"); // SAFE
        byte[] digest = sha256.digest(plain);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // SAFE
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        SecureRandom sr = new SecureRandom();
        int nonce = sr.nextInt(); // SAFE
        return cipher.doFinal(digest);
    }
}

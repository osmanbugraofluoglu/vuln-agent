import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Hashtable;
import java.util.Set;
import java.util.logging.Logger;
import javax.naming.Context;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

@RestController
@RequestMapping("/ext")
public class ExtendedWebCases {

    private static final Logger LOGGER = Logger.getLogger(ExtendedWebCases.class.getName());
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com", "cdn.example.com");

    private String cleanSpaces(String raw) {
        return raw == null ? "" : raw.trim();
    }

    @PostMapping("/deserialize/unsafe")
    public String deserializeUnsafe(@RequestParam String payload) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(cleanSpaces(payload));
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
        Object obj = ois.readObject(); // VULN CWE-502
        return obj.toString();
    }

    @PostMapping("/deserialize/safe")
    public String deserializeSafe(@RequestParam String payload) throws Exception {
        byte[] bytes = Base64.getDecoder().decode(cleanSpaces(payload));
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes));
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.lang.String;!*"));
        Object obj = ois.readObject(); // SAFE
        return obj.toString();
    }

    @PostMapping("/xml/unsafe")
    public String parseXmlUnsafe(@RequestParam String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(new InputSource(new StringReader(xml))); // VULN CWE-611
        return doc.getDocumentElement().getNodeName();
    }

    @PostMapping("/xml/safe")
    public String parseXmlSafe(@RequestParam String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(new InputSource(new StringReader(xml))); // SAFE
        return doc.getDocumentElement().getNodeName();
    }

    @GetMapping("/fetch/unsafe")
    public int fetchUrlUnsafe(@RequestParam String targetUrl) throws Exception {
        URL url = new URL(cleanSpaces(targetUrl));
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(); // VULN CWE-918
        return conn.getResponseCode();
    }

    @GetMapping("/fetch/safe")
    public int fetchUrlSafe(@RequestParam String targetUrl) throws Exception {
        URI uri = URI.create(cleanSpaces(targetUrl));
        if (!ALLOWED_HOSTS.contains(uri.getHost())) {
            throw new IllegalArgumentException("Host not allowed");
        }
        URL url = uri.toURL();
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(); // SAFE
        return conn.getResponseCode();
    }

    @GetMapping("/redirect/unsafe")
    public void redirectUnsafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        response.sendRedirect(next); // VULN CWE-601
    }

    @GetMapping("/redirect/spring-unsafe")
    public String redirectSpringUnsafe(@RequestParam String next) {
        return "redirect:" + next; // VULN CWE-601
    }

    @GetMapping("/redirect/safe")
    public void redirectSafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (next == null || !next.startsWith("/") || next.startsWith("//")) {
            response.sendError(400);
            return;
        }
        response.sendRedirect(next); // SAFE
    }

    @GetMapping("/ldap/unsafe")
    public boolean ldapSearchUnsafe(@RequestParam String user) throws Exception {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        DirContext ctx = new InitialDirContext(env);
        String filter = "(uid=" + user + ")";
        return ctx.search("ou=users,dc=example,dc=com", filter, new SearchControls()).hasMore(); // VULN CWE-90
    }

    @GetMapping("/ldap/safe")
    public boolean ldapSearchSafe(@RequestParam String user) throws Exception {
        if (!user.matches("^[a-zA-Z0-9_]{1,32}$")) {
            throw new IllegalArgumentException("Invalid username");
        }
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        DirContext ctx = new InitialDirContext(env);
        String filter = "(uid=" + user + ")";
        return ctx.search("ou=users,dc=example,dc=com", filter, new SearchControls()).hasMore(); // SAFE
    }

    @GetMapping("/xpath/unsafe")
    public String xpathUnsafe(@RequestParam String username) throws Exception {
        DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        Document doc = db.parse(new ByteArrayInputStream("<users/>".getBytes(StandardCharsets.UTF_8)));
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//user[name='" + username + "']/email/text()";
        return xpath.evaluate(expr, doc); // VULN CWE-643
    }

    @GetMapping("/xpath/safe")
    public String xpathSafe(@RequestParam String username) throws Exception {
        if (!username.matches("^[a-zA-Z0-9_]{1,32}$")) {
            throw new IllegalArgumentException("Invalid username");
        }
        DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        Document doc = db.parse(new ByteArrayInputStream("<users/>".getBytes(StandardCharsets.UTF_8)));
        XPath xpath = XPathFactory.newInstance().newXPath();
        String expr = "//user[name='" + username + "']/email/text()";
        return xpath.evaluate(expr, doc); // SAFE
    }

    @PostMapping("/log/unsafe")
    public void logUnsafe(@RequestParam String user) {
        LOGGER.info("Login failed for user: " + user); // VULN CWE-117
    }

    @PostMapping("/log/safe")
    public void logSafe(@RequestParam String user) {
        String sanitized = user.replace("\n", "").replace("\r", "");
        LOGGER.info("Login failed for user: " + sanitized); // SAFE
    }
}

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.sql.DataSource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

@RestController
@RequestMapping("/inline")
public class InlineController {

    private static final Set<String> SORTABLE = Set.of("username", "email", "created_at");
    private final DataSource dataSource;

    public InlineController(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    // Reads the first column of every row.
    private List<String> drain(ResultSet rs) throws SQLException {
        List<String> rows = new ArrayList<>();
        while (rs.next()) {
            rows.add(rs.getString(1));
        }
        return rows;
    }

    // Single-function flow: request.getParameter straight into a concatenated query.
    @GetMapping("/sql/concat")
    public List<String> sqlConcat(HttpServletRequest request) throws SQLException {
        String name = request.getParameter("name");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE username = '" + name + "'")); // VULN CWE-89
        }
    }

    // Single-function flow with String.format.
    @GetMapping("/sql/format")
    public List<String> sqlFormat(@RequestParam("name") String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            String sql = String.format("SELECT username FROM users WHERE username = '%s'", name);
            return drain(st.executeQuery(sql)); // VULN CWE-89
        }
    }

    // Single-function flow with StringBuilder.
    @GetMapping("/sql/builder")
    public List<String> sqlBuilder(HttpServletRequest request) throws SQLException {
        StringBuilder sb = new StringBuilder("SELECT username FROM users WHERE username = '");
        sb.append(request.getParameter("name")).append("'");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery(sb.toString())); // VULN CWE-89
        }
    }

    // Insufficient sanitization: quote removal only. Still vulnerable.
    @GetMapping("/sql/stripped")
    public List<String> sqlStripped(@RequestParam("name") String name) throws SQLException {
        String cleaned = name.replace("'", "");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE username = '" + cleaned + "'")); // VULN CWE-89
        }
    }

    // Safe twin: PreparedStatement.
    @GetMapping("/sql/prepared")
    public List<String> sqlPrepared(HttpServletRequest request) throws SQLException {
        String name = request.getParameter("name");
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT username FROM users WHERE username = ?")) {
            ps.setString(1, name); // SAFE
            return drain(ps.executeQuery());
        }
    }

    // Safe twin: the id is parsed to an int first.
    @GetMapping("/sql/by-id")
    public List<String> sqlById(@RequestParam("id") String idText) throws SQLException {
        int id = Integer.parseInt(idText.trim());
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE id = " + id)); // SAFE
        }
    }

    // Unsafe ORDER BY.
    @GetMapping("/sql/order")
    public List<String> sqlOrder(HttpServletRequest request) throws SQLException {
        String sort = request.getParameter("sort");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users ORDER BY " + sort)); // VULN CWE-89
        }
    }

    // Safe twin: whitelisted ORDER BY.
    @GetMapping("/sql/order-safe")
    public List<String> sqlOrderSafe(@RequestParam("sort") String sort) throws SQLException {
        String col = SORTABLE.contains(sort) ? sort : "username";
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users ORDER BY " + col)); // SAFE
        }
    }

    // Single-function command injection through sh -c.
    @GetMapping("/cmd/concat")
    public String cmdConcat(HttpServletRequest request) throws IOException {
        String host = request.getParameter("host");
        Process p = Runtime.getRuntime().exec(new String[] {"sh", "-c", "nslookup " + host}); // VULN CWE-78
        return new String(p.getInputStream().readAllBytes());
    }

    // Safe twin: whitelist and argv array without a shell.
    @GetMapping("/cmd/args")
    public String cmdArgs(@RequestParam("host") String host) throws IOException {
        if (!host.matches("[A-Za-z0-9][A-Za-z0-9.-]{0,252}")) {
            throw new IllegalArgumentException("invalid host");
        }
        Process p = new ProcessBuilder("nslookup", host).start(); // SAFE
        return new String(p.getInputStream().readAllBytes());
    }

    // Single-function path traversal.
    @GetMapping("/file/concat")
    public String fileConcat(HttpServletRequest request) throws IOException {
        String name = request.getParameter("name");
        return Files.readString(Paths.get("/srv/app/files/" + name)); // VULN CWE-22
    }

    // Safe twin: normalized path must stay under the base directory.
    @GetMapping("/file/safe")
    public String fileSafe(@RequestParam("name") String name) throws IOException {
        Path base = Paths.get("/srv/app/files").toAbsolutePath().normalize();
        Path target = base.resolve(name).normalize();
        if (!target.startsWith(base)) {
            throw new SecurityException("path escapes base directory");
        }
        return Files.readString(target); // SAFE
    }

    // Single-function reflected XSS.
    @GetMapping(value = "/xss/raw", produces = "text/html")
    public String xssRaw(HttpServletRequest request) {
        String name = request.getParameter("name");
        return "<html><body><h1>Hello " + name + "</h1></body></html>"; // VULN CWE-79
    }

    // Safe twin: HTML escaped.
    @GetMapping(value = "/xss/escaped", produces = "text/html")
    public String xssEscaped(@RequestParam("name") String name) {
        return "<html><body><h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1></body></html>"; // SAFE
    }
}

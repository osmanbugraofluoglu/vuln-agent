import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.*;

@RestController
@RequestMapping("/api/direct")
public class DirectFlowCases {

    private final Connection conn;

    public DirectFlowCases(Connection conn) {
        this.conn = conn;
    }

    // Direct SQLi in one function using request.getParameter and plus concatenation
    @GetMapping("/sql")
    public void directSql(HttpServletRequest request) throws SQLException {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM products WHERE id = " + id); // VULN CWE-89
    }

    // Safe direct SQL using parseInt validation
    @GetMapping("/sql-safe")
    public void directSqlSafe(HttpServletRequest request) throws SQLException {
        String idParam = request.getParameter("id");
        int id = Integer.parseInt(idParam);
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM products WHERE id = " + id); // SAFE
    }

    // Cross Site Scripting reflecting input directly
    @GetMapping("/greet")
    public String greetUser(@RequestParam String name) {
        return "<html><body>Hello " + name + "</body></html>"; // VULN CWE-79
    }

    // Safe Cross Site Scripting escaping input
    @GetMapping("/greet-safe")
    public String greetUserSafe(@RequestParam String name) {
        String safeName = org.owasp.encoder.Encode.forHtml(name);
        return "<html><body>Hello " + safeName + "</body></html>"; // SAFE
    }
}

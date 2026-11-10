import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import java.sql.*;
import java.io.*;

@RestController
@RequestMapping("/api/system")
public class RawJdbcCases {

    private final SystemService service;

    public RawJdbcCases(SystemService service) {
        this.service = service;
    }

    @GetMapping("/find")
    public void findUser(@RequestParam String name) throws SQLException {
        service.findUserByName(name);
    }

    @GetMapping("/find-safe")
    public void findUserSafe(@RequestParam String name) throws SQLException {
        service.findUserByNameSafe(name);
    }

    @GetMapping("/delete")
    public void deleteUser(@RequestParam String id) throws SQLException {
        service.deleteUser(id);
    }

    @GetMapping("/delete-safe")
    public void deleteUserSafe(@RequestParam String id) throws SQLException {
        service.deleteUserSafe(id);
    }

    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        service.pingHost(host);
    }

    @GetMapping("/ping-safe")
    public void pingSafe(@RequestParam String host) throws IOException {
        service.pingHostSafe(host);
    }
}

@Service
class SystemService {

    private final UserRepository repository;

    SystemService(UserRepository repository) {
        this.repository = repository;
    }

    public void findUserByName(String name) throws SQLException {
        repository.findUserByName(name);
    }

    public void findUserByNameSafe(String name) throws SQLException {
        repository.findUserByNameSafe(name);
    }

    public void deleteUser(String id) throws SQLException {
        repository.deleteUser(id);
    }

    public void deleteUserSafe(String id) throws SQLException {
        repository.deleteUserSafe(id);
    }

    public void pingHost(String host) throws IOException {
        repository.pingHost(host);
    }

    public void pingHostSafe(String host) throws IOException {
        repository.pingHostSafe(host);
    }
}

@Repository
class UserRepository {
    private Connection conn;

    public UserRepository(Connection conn) {
        this.conn = conn;
    }

    // Executes SQL query using String.format with insufficient sanitization
    public void findUserByName(String name) throws SQLException {
        Statement stmt = conn.createStatement();
        String sanitizedName = name.replace("'", "");
        String query = String.format("SELECT * FROM users WHERE name = '%s'", sanitizedName);
        stmt.executeQuery(query); // VULN CWE-89
    }

    // Executes a safe SQL query using PreparedStatement for name
    public void findUserByNameSafe(String name) throws SQLException {
        String query = "SELECT * FROM users WHERE name = ?";
        PreparedStatement pstmt = conn.prepareStatement(query);
        pstmt.setString(1, name);
        pstmt.executeQuery(); // SAFE
    }

    // Executes a SQL query using StringBuilder
    public void deleteUser(String id) throws SQLException {
        Statement stmt = conn.createStatement();
        StringBuilder sb = new StringBuilder("DELETE FROM users WHERE id = ");
        sb.append(id);
        stmt.executeUpdate(sb.toString()); // VULN CWE-89
    }

    // Safely executes a SQL query using PreparedStatement instead of StringBuilder
    public void deleteUserSafe(String id) throws SQLException {
        PreparedStatement pstmt = conn.prepareStatement("DELETE FROM users WHERE id = ?");
        pstmt.setString(1, id);
        pstmt.executeUpdate(); // SAFE
    }

    // System command execution using StringBuilder
    public void pingHost(String host) throws IOException {
        StringBuilder cmd = new StringBuilder();
        cmd.append("ping -c 1 ").append(host);
        Runtime.getRuntime().exec(cmd.toString()); // VULN CWE-78
    }

    // Safe system command execution using validated input and array format
    public void pingHostSafe(String host) throws IOException {
        String safeHost = host.matches("^[a-zA-Z0-9.-]+$") ? host : "127.0.0.1";
        Runtime.getRuntime().exec(new String[]{"ping", "-c", "1", safeHost}); // SAFE
    }
}


import org.springframework.web.bind.annotation.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.*;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.*;
import java.util.*;

@RestController
@RequestMapping("/api/users")
public class SqlInjectionCases {

    private final VulnerableUserService vulnerableService;
    private final SafeUserService safeService;

    public SqlInjectionCases(VulnerableUserService vulnerableService,
                             SafeUserService safeService) {
        this.vulnerableService = vulnerableService;
        this.safeService = safeService;
    }

    // VULN: Direct SQL Injection through request.getParameter and string concatenation.
    @GetMapping("/direct")
    public List<Map<String, Object>> directInjection(HttpServletRequest request) {
        String username = request.getParameter("username");
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        return vulnerableService.executeDirect(sql); // VULN CWE-89
    }

    // SAFE: User input is bound as a parameter.
    @GetMapping("/direct-safe")
    public List<Map<String, Object>> directSafe(HttpServletRequest request) {
        String username = request.getParameter("username");
        return safeService.findByUsername(username);
    }

    // VULN: SQL Injection through String.format and multi-hop taint propagation.
    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String keyword) {
        return vulnerableService.searchUsers(keyword);
    }

    // VULN: SQL Injection through StringBuilder.
    @GetMapping("/builder")
    public List<Map<String, Object>> builder(@RequestParam String role) {
        return vulnerableService.findByRole(role);
    }

    // VULN: Removing single quotes is insufficient SQL sanitization.
    @GetMapping("/sanitize")
    public List<Map<String, Object>> insufficientSanitization(
            @RequestParam String username) {
        String cleaned = username.replace("'", "");
        return vulnerableService.findByUsernameUnsafe(cleaned);
    }

    // SAFE: Numeric conversion prevents arbitrary SQL syntax in the numeric value.
    @GetMapping("/numeric")
    public List<Map<String, Object>> numericSearch(@RequestParam String id) {
        try {
            int parsedId = Integer.parseInt(id);
            return safeService.findById(parsedId);
        } catch (NumberFormatException exception) {
            return Collections.emptyList();
        }
    }

    // SAFE: ORDER BY is selected exclusively from a fixed whitelist.
    @GetMapping("/sorted")
    public List<Map<String, Object>> safeSorting(
            @RequestParam String sortField,
            @RequestParam(defaultValue = "ASC") String direction) {
        return safeService.findSorted(sortField, direction);
    }
}

@Service
class VulnerableUserService {

    private final VulnerableUserRepository repository;

    VulnerableUserService(VulnerableUserRepository repository) {
        this.repository = repository;
    }

    // VULN: User-controlled data reaches the repository after two function calls.
    public List<Map<String, Object>> searchUsers(String keyword) {
        return repository.searchWithFormat(keyword);
    }

    // VULN: User-controlled data reaches a dynamically constructed SQL statement.
    public List<Map<String, Object>> findByRole(String role) {
        return repository.searchWithBuilder(role);
    }

    // VULN: Previously sanitized input is still concatenated into SQL.
    public List<Map<String, Object>> findByUsernameUnsafe(String username) {
        return repository.searchByUsernameUnsafe(username);
    }

    public List<Map<String, Object>> executeDirect(String sql) {
        return repository.executeRaw(sql);
    }
}

@Repository
class VulnerableUserRepository {

    private final JdbcTemplate jdbcTemplate;

    VulnerableUserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    // VULN: String.format inserts untrusted input directly into SQL.
    public List<Map<String, Object>> searchWithFormat(String keyword) {
        String sql = String.format(
                "SELECT * FROM users WHERE username LIKE '%%%s%%'",
                keyword);
        return jdbcTemplate.queryForList(sql); // VULN CWE-89
    }

    // VULN: StringBuilder is used to construct SQL with untrusted input.
    public List<Map<String, Object>> searchWithBuilder(String role) {
        StringBuilder sql = new StringBuilder(
                "SELECT * FROM users WHERE role = '");
        sql.append(role).append("'");
        return jdbcTemplate.queryForList(sql.toString()); // VULN CWE-89
    }

    // VULN: Removing apostrophes does not make arbitrary SQL fragments safe.
    public List<Map<String, Object>> searchByUsernameUnsafe(String username) {
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        return jdbcTemplate.queryForList(sql); // VULN CWE-89
    }

    public List<Map<String, Object>> executeRaw(String sql) {
        return jdbcTemplate.queryForList(sql); // VULN CWE-89
    }
}

@Service
class SafeUserService {

    private final SafeUserRepository repository;

    SafeUserService(SafeUserRepository repository) {
        this.repository = repository;
    }

    public List<Map<String, Object>> findByUsername(String username) {
        return repository.findByUsername(username);
    }

    public List<Map<String, Object>> findById(int id) {
        return repository.findById(id);
    }

    public List<Map<String, Object>> findSorted(String field, String direction) {
        return repository.findSorted(field, direction);
    }
}

@Repository
class SafeUserRepository {

    private final JdbcTemplate jdbcTemplate;

    SafeUserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    // SAFE: Prepared parameters prevent user input from becoming SQL syntax.
    public List<Map<String, Object>> findByUsername(String username) {
        return jdbcTemplate.queryForList(
                "SELECT * FROM users WHERE username = ?", username);
    }

    // SAFE: The parsed integer is bound as a SQL parameter.
    public List<Map<String, Object>> findById(int id) {
        return jdbcTemplate.queryForList(
                "SELECT * FROM users WHERE id = ?", id);
    }

    // SAFE: Dynamic identifiers and directions are restricted to fixed values.
    public List<Map<String, Object>> findSorted(String field, String direction) {
        Set<String> allowedFields = Set.of("username", "id", "role");
        String safeField = allowedFields.contains(field) ? field : "id";
        String safeDirection = "DESC".equalsIgnoreCase(direction) ? "DESC" : "ASC";
        String sql = "SELECT * FROM users ORDER BY " + safeField + " " + safeDirection;
        return jdbcTemplate.queryForList(sql); // SAFE
    }
}

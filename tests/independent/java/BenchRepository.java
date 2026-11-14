import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.sql.DataSource;

public class BenchRepository {

    private static final String TABLE = "users";
    private static final Set<String> SORTABLE = Set.of("username", "email", "created_at");
    private final DataSource dataSource;

    public BenchRepository(DataSource dataSource) {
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

    // Sink for the concatenation flow. Vulnerable twin of findByNamePrepared.
    public List<String> findByNameConcat(String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE username = '" + name + "'")); // VULN CWE-89
        }
    }

    // Sink for the String.format flow.
    public List<String> findByNameFormat(String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            String sql = String.format("SELECT username FROM users WHERE username = '%s'", name);
            return drain(st.executeQuery(sql)); // VULN CWE-89
        }
    }

    // Sink for the StringBuilder flow.
    public List<String> findByNameBuilder(String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            StringBuilder sb = new StringBuilder("SELECT username FROM users WHERE username = '");
            sb.append(name).append("'");
            return drain(st.executeQuery(sb.toString())); // VULN CWE-89
        }
    }

    // Insufficient sanitization: removing single quotes does not stop backslash or numeric-context injection. Still vulnerable.
    public List<String> findByNameStripped(String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            String cleaned = name.replace("'", "");
            return drain(st.executeQuery("SELECT username FROM users WHERE username = '" + cleaned + "'")); // VULN CWE-89
        }
    }

    // Safe twin: bound parameter.
    public List<String> findByNamePrepared(String name) throws SQLException {
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT username FROM users WHERE username = ?")) {
            ps.setString(1, name); // SAFE
            return drain(ps.executeQuery());
        }
    }

    // Safe twin: the id is already an int, so concatenation cannot carry SQL text.
    public List<String> findByIdNumeric(int id) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE id = " + id)); // SAFE
        }
    }

    // ORDER BY cannot be parameterized, and the column is used as-is.
    public List<String> findAllOrderedUnsafe(String column) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users ORDER BY " + column)); // VULN CWE-89
        }
    }

    // Safe twin: the column is checked against a whitelist before concatenation.
    public List<String> findAllOrderedWhitelist(String column) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            String col = SORTABLE.contains(column) ? column : "username";
            return drain(st.executeQuery("SELECT username FROM users ORDER BY " + col)); // SAFE
        }
    }

    // Deceptive: PreparedStatement is used, but the LIKE term is concatenated into the statement text.
    public List<String> searchLikeBroken(String term) throws SQLException {
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT username FROM users WHERE username LIKE '%" + term + "%' AND active = ?")) { // VULN CWE-89
            ps.setBoolean(1, true);
            return drain(ps.executeQuery());
        }
    }

    // Safe twin: wildcards are added to the bound value, not the SQL text.
    public List<String> searchLikePrepared(String term) throws SQLException {
        try (Connection c = dataSource.getConnection();
             PreparedStatement ps = c.prepareStatement("SELECT username FROM users WHERE username LIKE ? AND active = ?")) {
            ps.setString(1, "%" + term + "%"); // SAFE
            ps.setBoolean(2, true);
            return drain(ps.executeQuery());
        }
    }

    // The caller supplies a whole WHERE fragment built from user input.
    public List<String> findByWhereClause(String whereClause) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE " + whereClause)); // VULN CWE-89
        }
    }

    // Safe twin: the service only passes fixed fragments selected from a whitelist map.
    public List<String> findByFixedFilter(String fixedFilter) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM users WHERE " + fixedFilter)); // SAFE
        }
    }

    // Safe: only constants are concatenated.
    public List<String> findAllConstant() throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            return drain(st.executeQuery("SELECT username FROM " + TABLE)); // SAFE
        }
    }
}

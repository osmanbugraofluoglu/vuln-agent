import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.jdbc.core.JdbcTemplate;

/*
 * Hedefler: JdbcTemplate.query / queryForObject / queryForList / queryForMap / queryForRowSet /
 * update / batchUpdate / execute (ilk argüman SQL), Statement.execute(sql, ..) çok argümanlı,
 * getWriter().print / write / format / printf (Object[] içindeki kirli argüman dahil),
 * Runtime.exec(String[] / String, ortam). Etiket, değerin hedefe verildiği satırdadır. SAFE
 * ikizler ? parametresi / sabit değer kullanıyor.
 */
public class SinkCases {

    private JdbcTemplate jdbcTemplate;
    private Statement stmt;

    public void jdbcList(HttpServletRequest request) {
        String sql = "SELECT * FROM users WHERE name = '" + request.getParameter("name") + "'";
        jdbcTemplate.queryForList(sql); // VULN CWE-89
    }

    public void jdbcListSafe(HttpServletRequest request) {
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", request.getParameter("name")); // SAFE
    }

    public void jdbcUpdate(HttpServletRequest request) {
        jdbcTemplate.update("UPDATE users SET bio = '" + request.getParameter("bio") + "'"); // VULN CWE-89
    }

    public void jdbcBatch(HttpServletRequest request) {
        jdbcTemplate.batchUpdate("DELETE FROM sessions WHERE k = '" + request.getHeader("X-Key") + "'"); // VULN CWE-89
    }

    public void helperTemplate(HttpServletRequest request) {
        String sql = "SELECT * FROM audit WHERE who = '" + request.getParameter("who") + "'";
        org.example.DatabaseHelper.JDBCtemplate.queryForRowSet(sql); // VULN CWE-89
    }

    public void statementWithKeys(HttpServletRequest request) throws Exception {
        String sql = "INSERT INTO notes (body) VALUES ('" + request.getParameter("body") + "')";
        stmt.execute(sql, Statement.RETURN_GENERATED_KEYS); // VULN CWE-89
    }

    public void writerFormat(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = request.getParameter("b");
        Object[] obj = {"a", bar};
        response.getWriter().format(java.util.Locale.US, "Formatted like: %1$s and %2$s.", obj); // VULN CWE-79
    }

    public void writerFormatSafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        Object[] obj = {"a", "b"};
        response.getWriter().format(java.util.Locale.US, "Formatted like: %1$s and %2$s.", obj); // SAFE
    }

    public void writerChars(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = request.getParameter("b");
        response.getWriter().write(bar.toCharArray(), 0, bar.length()); // VULN CWE-79
    }

    public void execWithEnv(HttpServletRequest request) throws Exception {
        String[] argsEnv = {"foo=" + request.getParameter("e")};
        Runtime r = Runtime.getRuntime();
        r.exec("printenv", argsEnv); // VULN CWE-78
    }

    public void execWithEnvSafe(HttpServletRequest request) throws Exception {
        Runtime r = Runtime.getRuntime();
        r.exec("printenv", new String[] {"foo=bar"}); // SAFE
    }

    public void execArray(HttpServletRequest request) throws Exception {
        String[] args = {"sh", "-c", "echo " + request.getParameter("m")};
        Runtime.getRuntime().exec(args); // VULN CWE-78
    }
}

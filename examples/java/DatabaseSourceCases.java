import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Properties;

/*
 * Veritabanından okunan metin kaynaktır (ikinci dereceden enjeksiyon). Ortam değişkeni de kaynak.
 */
public class DatabaseSourceCases {

    public void named(Connection con, PreparedStatement st) throws Exception {
        try (ResultSet rs = st.executeQuery()) {
            while (rs.next()) {
                String name = rs.getString("name");
                con.createStatement().executeUpdate("DELETE FROM t WHERE n = '" + name + "'"); // VULN CWE-89
            }
        }
    }

    public void ordinal(ResultSet rs) throws Exception {
        Runtime.getRuntime().exec(rs.getString(1)); // VULN CWE-78
    }

    public void inferred(PreparedStatement st) throws Exception {
        var rs = st.executeQuery();
        String tool = rs.getString(1);
        Runtime.getRuntime().exec("sh -c " + tool); // VULN CWE-78
    }

    public void env() throws Exception {
        Runtime.getRuntime().exec(System.getenv("TOOL")); // VULN CWE-78
    }

    public void number(Connection con, ResultSet rs) throws Exception {
        int id = rs.getInt(1);
        con.createStatement().executeUpdate("DELETE FROM t WHERE id = " + id); // SAFE
    }

    public void parameterized(Connection con, ResultSet rs) throws Exception {
        PreparedStatement ps = con.prepareStatement("DELETE FROM t WHERE n = ?"); // SAFE
        ps.setString(1, rs.getString("name"));
    }

    public void overwritten(Connection con, ResultSet rs) throws Exception {
        String name = rs.getString(1);
        name = "fixed";
        con.createStatement().executeUpdate("DELETE FROM t WHERE n = '" + name + "'"); // SAFE
    }

    public void other(Properties rs) throws Exception {
        Runtime.getRuntime().exec(rs.getProperty("tool")); // SAFE
    }
}

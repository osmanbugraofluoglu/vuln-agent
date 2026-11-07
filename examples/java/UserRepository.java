import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;

/*
 * UserController'dan çağrılan veri erişim katmanı. SQL burada çalışıyor.
 */
public class UserRepository {

    private Connection conn;

    // Sorgu parametreden birleştiriliyor (girdi UserController.main -> show -> burası)
    public ResultSet findByName(String name) throws Exception {
        String q = "SELECT * FROM users WHERE name = '" + name + "'";
        return query(q);
    }

    // Yardımcı: verilen sorguyu çalıştırır. findByName birleştirilmiş sorgu veriyor.
    private ResultSet query(String sql) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery(sql); // VULN CWE-89
    }

    // Genel çalıştırıcı: UserController.report birleştirilmiş sorgu veriyor
    public ResultSet run(String sql) throws Exception {
        return conn.createStatement().executeQuery(sql); // VULN CWE-89
    }

    // Genel çalıştırıcı: sadece sabit sorguyla çağrılıyor
    public ResultSet runFixed(String sql) throws Exception {
        return conn.createStatement().executeQuery(sql); // SAFE
    }

    // Girdi buraya kadar geliyor ama PreparedStatement ile bağlanıyor
    public void updateName(String oldName, String newName) throws Exception {
        PreparedStatement ps = conn.prepareStatement("UPDATE users SET name = ? WHERE name = ?"); // SAFE
        ps.setString(1, newName);
        ps.setString(2, oldName);
        ps.executeUpdate(); // SAFE
    }
}

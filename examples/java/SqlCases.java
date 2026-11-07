import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/*
 * SQL injection (CWE-89) test örnekleri: tek metot içi durumlar.
 * Etiket, kirli SQL metninin SQL API'sine (executeQuery, executeUpdate, prepareStatement ...)
 * verildiği satırdadır. Her VULN'ün yanında ona benzeyen bir SAFE ikizi var.
 */
public class SqlCases {

    private Connection conn;

    // Parametre doğrudan birleştirilip sorguya giriyor
    public ResultSet findUser(String username) throws Exception {
        String query = "SELECT * FROM users WHERE name = '" + username + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeQuery(query); // VULN CWE-89
    }

    // Aynı sorgu, PreparedStatement + ? + setString ile
    public ResultSet findUserSafe(String username) throws Exception {
        String query = "SELECT * FROM users WHERE name = ?";
        PreparedStatement ps = conn.prepareStatement(query); // SAFE
        ps.setString(1, username);
        return ps.executeQuery(); // SAFE
    }

    // Servlet: request.getParameter -> birleştirme -> executeUpdate
    public void deleteOrder(HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        stmt.executeUpdate("DELETE FROM orders WHERE id = " + id); // VULN CWE-89
    }

    // Aynı girdi, önce sayıya çevriliyor: birleştirilen değer artık sayı
    public void deleteOrderSafe(HttpServletRequest request) throws Exception {
        int id = Integer.parseInt(request.getParameter("id"));
        Statement stmt = conn.createStatement();
        stmt.executeUpdate("DELETE FROM orders WHERE id = " + id); // SAFE
    }

    // StringBuilder ile adım adım oluşturulan sorgu
    public ResultSet search(String keyword, String sort) throws Exception {
        StringBuilder sb = new StringBuilder("SELECT * FROM products WHERE name LIKE '%");
        sb.append(keyword).append("%' ORDER BY ");
        sb.append(sort);
        String sql = sb.toString();
        return conn.createStatement().executeQuery(sql); // VULN CWE-89
    }

    // StringBuilder, ama eklenen her şey sabit
    public ResultSet listProducts() throws Exception {
        StringBuilder sb = new StringBuilder("SELECT * FROM products");
        sb.append(" ORDER BY name");
        return conn.createStatement().executeQuery(sb.toString()); // SAFE
    }

    // String.format ile oluşturulan sorgu, zincirli çağrı iki satıra yayılıyor
    public ResultSet byCity(String city) throws Exception {
        return conn.createStatement()
                .executeQuery(String.format("SELECT * FROM shops WHERE city = '%s'", city)); // VULN CWE-89
    }

    // += ile büyüyen sorgu
    public void archive(String owner, String status) throws Exception {
        String sql = "UPDATE docs SET archived = 1 WHERE owner = '" + owner + "'";
        if (status != null) {
            sql += " AND status = '" + status + "'";
        }
        conn.createStatement().execute(sql); // VULN CWE-89
    }

    // Birleştirme var ama parçalar sabit (tablo adı yerel sabit)
    public ResultSet countRows() throws Exception {
        String table = "audit_log";
        String sql = "SELECT COUNT(*) FROM " + table;
        return conn.createStatement().executeQuery(sql); // SAFE
    }

    // Sayı türündeki parametre birleştiriliyor: enjeksiyon olmaz
    public ResultSet byId(int id) throws Exception {
        return conn.createStatement().executeQuery("SELECT * FROM users WHERE id = " + id); // SAFE
    }

    // PreparedStatement yanlış kullanımı: sorgu yine birleştirmeyle oluşturuluyor
    public ResultSet byEmail(String email) throws Exception {
        PreparedStatement ps = conn.prepareStatement( // VULN CWE-89
                "SELECT * FROM users WHERE email = '" + email + "'");
        return ps.executeQuery();
    }

    // Spring: @RequestParam ile gelen değer birleştiriliyor
    @GetMapping("/books")
    public ResultSet books(@RequestParam("author") String author) throws Exception {
        String q = "SELECT * FROM books WHERE author = '" + author + "'";
        return conn.createStatement().executeQuery(q); // VULN CWE-89
    }

    // Spring: aynı girdi, isimli parametreyle
    @GetMapping("/books2")
    public ResultSet booksSafe(@RequestParam("author") String author) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM books WHERE author = ?"); // SAFE
        ps.setString(1, author);
        return ps.executeQuery();
    }

    // Toplu işlem: addBatch'e birleştirilmiş sorgu
    public void tagAll(String[] tags) throws Exception {
        Statement stmt = conn.createStatement();
        for (String tag : tags) {
            stmt.addBatch("INSERT INTO tags(name) VALUES ('" + tag + "')"); // VULN CWE-89
        }
        stmt.executeBatch();
    }

    // "execute" adlı ama SQL olmayan bir çağrı (iş kuyruğu)
    public void schedule(java.util.concurrent.Executor executor, Runnable job) {
        executor.execute(job); // SAFE
    }
}

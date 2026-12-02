import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Sabit koşullu ölü dal: koşul derleme zamanında hesaplanabiliyorsa çalışmayan dal akıştan
 * çıkar. Her kalıbın kirli dalı ölü (SAFE) ve canlı (VULN) hali var; koşul sabit değilse (ya da
 * değişken sonradan değişiyorsa) iki dal da canlı sayılır.
 */
public class DeadBranchCases {

    private static final int LIMIT = 10;
    private Connection conn;

    public void deadTernary(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        int num = 86;
        String bar = (7 * 42) - num > 200 ? "constant" : param;
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void liveTernary(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        int num = 196;
        String bar = (7 * 42) - num > 200 ? "constant" : param;
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void deadElse(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        if (LIMIT < 20) {
            bar = "constant";
        } else {
            bar = param;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void liveElse(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        if (LIMIT > 20) {
            bar = "constant";
        } else {
            bar = param;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void deadThen(HttpServletRequest request) throws Exception {
        String bar = "constant";
        int num = 106;
        if ((500 / 42) + num < 100) bar = request.getParameter("p");
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    // num sonradan değişiyor: koşul sabit değil
    public void changedVariable(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        int num = 86;
        num += param.length();
        String bar = (7 * 42) - num > 200 ? "constant" : param;
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void unknownCondition(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar = param.length() > 200 ? "constant" : param;
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

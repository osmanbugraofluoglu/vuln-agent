import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Sabite yeniden atama: değişkene sabit atanınca kirlilik o noktadan sonra düşer; dallarda bütün
 * dallar sabit atıyorsa. Her kalıbın sabitlenen (SAFE) ve kirli kalan (VULN) hali var.
 */
public class ConstReassignCases {

    private Connection conn;

    public void overwritten(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        bar = "constant";
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    // Sabit atama kullanımdan sonra
    public void overwrittenLate(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
        bar = "constant";
    }

    public void taintedAgain(HttpServletRequest request) throws Exception {
        String bar = "constant";
        bar = request.getParameter("p");
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void allBranches(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        if (bar.length() > 3) {
            bar = "long";
        } else {
            bar = "short";
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void oneBranch(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        if (bar.length() > 3) {
            bar = "long";
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void exitBranch(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        if (bar.length() > 3) {
            bar = request.getHeader("X");
            return;
        } else {
            bar = "short";
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    // Döngü bir önceki turda kirletmiş olabilir
    public void loopCarried(HttpServletRequest request) throws Exception {
        String bar = "constant";
        for (int i = 0; i < 2; i++) {
            conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
            bar = request.getParameter("p");
        }
    }

    // try yarıda kesilmiş olabilir: sabit atama çalışmayabilir
    public void tryMaybe(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        try {
            conn.close();
            bar = "constant";
        } catch (Exception e) {
            conn.clearWarnings();
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void everyCase(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        switch (bar.length()) {
            case 1:
                bar = "one";
                break;
            default:
                bar = "many";
                break;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void missingDefault(HttpServletRequest request) throws Exception {
        String bar = request.getParameter("p");
        switch (bar.length()) {
            case 1:
                bar = "one";
                break;
            case 2:
                bar = "two";
                break;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

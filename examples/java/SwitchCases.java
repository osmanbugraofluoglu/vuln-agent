import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Switch: seçici sabitse sadece seçilen case (break yoksa ardından gelenler) geçerli. Her kalıbın
 * kirli case'i seçilmeyen (SAFE) ve seçilen (VULN) hali var.
 */
public class SwitchCases {

    private Connection conn;

    public void unselectedCase(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        String guess = "ABC";
        char target = guess.charAt(1);
        switch (target) {
            case 'A':
                bar = param;
                break;
            case 'B':
                bar = "bob";
                break;
            case 'C':
            case 'D':
                bar = param;
                break;
            default:
                bar = "other";
                break;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void selectedCase(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        String guess = "ABC";
        char target = guess.charAt(2);
        switch (target) {
            case 'A':
                bar = "alice";
                break;
            case 'B':
                bar = "bob";
                break;
            case 'C':
            case 'D':
                bar = param;
                break;
            default:
                bar = "other";
                break;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    // break yok: seçilen case'ten sonraki de çalışır
    public void fallThrough(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar = "start";
        int target = 1;
        switch (target) {
            case 1:
                bar = "one";
            case 2:
                bar = param;
                break;
            default:
                bar = "other";
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void unselectedArrow(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        int target = 2;
        String bar = switch (target) {
            case 1 -> param;
            default -> "other";
        };
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void selectedArrow(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        int target = 1;
        String bar = switch (target) {
            case 1 -> param;
            default -> "other";
        };
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    // Seçici sabit değil
    public void unknownSelector(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        switch (param.length()) {
            case 1:
                bar = param;
                break;
            default:
                bar = "other";
                break;
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

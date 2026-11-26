import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Metotlar arası dönüş değeri: kirli argüman alan bir metot (iç sınıf / yardımcı sınıf) onu ya
 * da ondan türettiği değeri döndürüyorsa çağrının sonucu kirlidir. Etiket, değerin tehlikeli
 * API'ye verildiği satırdadır. SAFE ikizlerde çağrılan metot sabit / sayı döndürüyor.
 */
public class ReturnFlowCases {

    private Connection conn;

    // İç sınıftaki metot parametreyi (kısaltıp) geri veriyor
    public void lookupAccount(HttpServletRequest request) throws Exception {
        String param = request.getParameter("account");
        String bar = new Shaper().shapeAccount(request, param);
        String sql = "SELECT * FROM accounts WHERE id = '" + bar + "'";
        conn.createStatement().execute(sql); // VULN CWE-89
    }

    // Aynı çağrı biçimi, ama metot sabit döndürüyor
    public void lookupAccountSafe(HttpServletRequest request) throws Exception {
        String param = request.getParameter("account");
        String bar = new Shaper().fixedAccount(request, param);
        String sql = "SELECT * FROM accounts WHERE id = '" + bar + "'";
        conn.createStatement().execute(sql); // SAFE
    }

    // Yardımcı sınıfta iki adım: seç + süsle (birleştirme yardımcının içinde)
    public void runReport(HttpServletRequest request) throws Exception {
        String name = ReportNames.decorateReport(ReportNames.pickReport(request.getHeader("X-Report")));
        Runtime.getRuntime().exec("sh -c generate " + name); // VULN CWE-78
    }

    public void runReportSafe(HttpServletRequest request) throws Exception {
        String name = ReportNames.decorateReport(ReportNames.fixedReport(request.getHeader("X-Report")));
        Runtime.getRuntime().exec("sh -c generate " + name); // SAFE
    }

    // Sayı döndüren yardımcı: sonuç enjeksiyon taşıyamaz
    public void pageOf(HttpServletRequest request) throws Exception {
        conn.createStatement().execute("SELECT * FROM t LIMIT 10 OFFSET " + Pages.parsePage(request.getParameter("p"))); // SAFE
    }

    private class Shaper {
        String shapeAccount(HttpServletRequest request, String param) {
            String bar = param;
            if (param != null && param.length() > 1) {
                bar = param.substring(0, param.length() - 1);
            }
            return bar;
        }

        String fixedAccount(HttpServletRequest request, String param) {
            String bar = "fixed_value";
            return bar;
        }
    }
}

class ReportNames {
    static String pickReport(String raw) {
        return raw.trim();
    }

    static String fixedReport(String raw) {
        return "daily";
    }

    static String decorateReport(String name) {
        return "report-" + name;
    }
}

class Pages {
    static int parsePage(String s) {
        return Integer.parseInt(s);
    }
}

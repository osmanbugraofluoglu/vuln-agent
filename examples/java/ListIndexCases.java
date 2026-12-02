import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

/*
 * Koleksiyonda sabit indeks: list.get(1) / remove(0) sonrası get(0) / dizi[1] sadece o elemanın
 * değerini taşır. İzlenemeyen durumlarda (koşullu ekleme, değişken indeks, listeyi başka metoda
 * verme) bütün liste kirli sayılır.
 */
public class ListIndexCases {

    private Connection conn;

    public void cleanElement(HttpServletRequest request) throws Exception {
        List<String> values = new ArrayList<String>();
        values.add("safe");
        values.add(request.getParameter("p"));
        values.add("moresafe");
        values.remove(0);
        String bar = values.get(1);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    public void taintedElement(HttpServletRequest request) throws Exception {
        List<String> values = new ArrayList<String>();
        values.add("safe");
        values.add(request.getParameter("p"));
        values.add("moresafe");
        values.remove(0);
        String bar = values.get(0);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void cleanArray(HttpServletRequest request) throws Exception {
        String[] parts = {"a", request.getParameter("p"), "c"};
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + parts[2] + "'"); // SAFE
    }

    public void taintedArray(HttpServletRequest request) throws Exception {
        String[] parts = {"a", request.getParameter("p"), "c"};
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + parts[1] + "'"); // VULN CWE-89
    }

    // Koşullu ekleme indeksleri kaydırır: izlenemez
    public void conditionalAdd(HttpServletRequest request) throws Exception {
        List<String> values = new ArrayList<String>();
        if (request.getParameter("x") != null) {
            values.add("maybe");
        }
        values.add(request.getParameter("p"));
        values.add("safe");
        String bar = values.get(1);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void variableIndex(HttpServletRequest request) throws Exception {
        List<String> values = new ArrayList<String>();
        values.add("safe");
        values.add(request.getParameter("p"));
        int i = request.getContentLength();
        String bar = values.get(i);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    // Listeyi alan metot sırasını değiştirebilir
    public void escapedList(HttpServletRequest request) throws Exception {
        List<String> values = new ArrayList<String>();
        values.add("safe");
        values.add(request.getParameter("p"));
        java.util.Collections.reverse(values);
        String bar = values.get(0);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    // Eleman listeye kirliyken girdi; değişkenin sonradan sabitlenmesi elemanı temizlemez
    public void storedBeforeReset(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        List<String> values = new ArrayList<String>();
        values.add(param);
        param = "constant";
        String bar = values.get(0);
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

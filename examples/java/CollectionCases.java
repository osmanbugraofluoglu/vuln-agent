import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Koleksiyonlar ve diziler: map.put(k, kirli) -> map.get(k) kirli (sabit anahtar ayrı izlenir:
 * başka anahtarın değeri temiz kalır); list.add(kirli) -> list.get(i) / iterator / for-each
 * kirli; dizi elemanı (arr[i] = kirli). Etiket, değerin tehlikeli API'ye verildiği satırdadır.
 */
public class CollectionCases {

    private Connection conn;

    public void mapValue(HttpServletRequest request) throws Exception {
        java.util.Map<String, Object> map = new java.util.HashMap<String, Object>();
        map.put("keyA", "a_Value");
        map.put("keyB", request.getParameter("q"));
        String bar = (String) map.get("keyB");
        conn.createStatement().execute("SELECT * FROM t WHERE c = '" + bar + "'"); // VULN CWE-89
    }

    // Aynı map, ama okunan anahtarın değeri sabit
    public void mapValueSafe(HttpServletRequest request) throws Exception {
        java.util.Map<String, Object> map = new java.util.HashMap<String, Object>();
        map.put("keyA", "a_Value");
        map.put("keyB", request.getParameter("q"));
        String bar = (String) map.get("keyA");
        conn.createStatement().execute("SELECT * FROM t WHERE c = '" + bar + "'"); // SAFE
    }

    public void listValue(HttpServletRequest request) throws Exception {
        java.util.List<String> values = new java.util.ArrayList<String>();
        values.add("safe");
        values.add(request.getParameter("q"));
        java.util.Iterator<String> it = values.iterator();
        it.next();
        String bar = it.next();
        conn.createStatement().execute("SELECT * FROM t WHERE c = '" + bar + "'"); // VULN CWE-89
    }

    public void commandList(HttpServletRequest request) throws Exception {
        java.util.List<String> argList = new java.util.ArrayList<String>();
        argList.add("sh");
        argList.add("-c");
        argList.add("echo " + request.getParameter("msg"));
        ProcessBuilder pb = new ProcessBuilder();
        pb.command(argList); // VULN CWE-78
        pb.start();
    }

    public void commandListSafe(HttpServletRequest request) throws Exception {
        java.util.List<String> argList = new java.util.ArrayList<String>();
        argList.add("ls");
        argList.add("-l");
        argList.add("/var/reports");
        ProcessBuilder pb = new ProcessBuilder();
        pb.command(argList); // SAFE
        pb.start();
    }

    public void arrayValue(HttpServletRequest request) throws Exception {
        String[] parts = new String[2];
        parts[0] = "fixed";
        parts[1] = request.getParameter("name");
        conn.createStatement().execute("SELECT * FROM t WHERE n = '" + parts[1] + "'"); // VULN CWE-89
    }

    public void arrayValueSafe(HttpServletRequest request) throws Exception {
        String[] parts = {"alpha", "beta"};
        conn.createStatement().execute("SELECT * FROM t WHERE n = '" + parts[1] + "'"); // SAFE
    }
}

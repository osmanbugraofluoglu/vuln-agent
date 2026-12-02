import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;

/*
 * Haritada ardışık yeniden atama: son atama geçerlidir. Anahtarlarda tire, okumada (String) dönüşümü
 * olan ve olmayan biçimler.
 */
public class MapReassignCases {

    public void castDash(HttpServletRequest request) throws IOException {
        HashMap<String, Object> map = new HashMap<String, Object>();
        map.put("part-1", "uptime");
        map.put("part-2", request.getParameter("v"));
        String v = (String) map.get("part-2");
        v = (String) map.get("part-1");
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void castDashDirty(HttpServletRequest request) throws IOException {
        HashMap<String, Object> map = new HashMap<String, Object>();
        map.put("part-1", "uptime");
        map.put("part-2", request.getParameter("v"));
        String v = (String) map.get("part-1");
        v = (String) map.get("part-2");
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void noCastDash(HttpServletRequest request) throws IOException {
        Map<String, String> map = new HashMap<>();
        map.put("part-1", "uptime");
        map.put("part-2", request.getParameter("v"));
        String v = map.get("part-2");
        v = map.get("part-1");
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void castPlainKey(HttpServletRequest request) throws IOException {
        java.util.Map<String, Object> map = new java.util.HashMap<String, Object>();
        map.put("first", "uptime");
        map.put("second", request.getParameter("v"));
        String v = "df";
        v = (String) map.get("second");
        v = (String) map.get("first");
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void throughReturn(HttpServletRequest request) throws IOException {
        Runtime.getRuntime().exec(choose(request.getParameter("v"))); // SAFE
    }

    private String choose(String raw) {
        Map<String, Object> map = new HashMap<>();
        map.put("part-1", "uptime");
        map.put("part-2", raw);
        String v = (String) map.get("part-2");
        v = (String) map.get("part-1");
        return v;
    }

    public void keyOverwritten(HttpServletRequest request) throws IOException {
        Map<String, Object> map = new HashMap<>();
        map.put("part-1", "uptime");
        map.put("part-1", request.getParameter("v"));
        String v = request.getParameter("w");
        v = (String) map.get("part-1");
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void onlyInBranch(HttpServletRequest request, boolean plain) throws IOException {
        Map<String, Object> map = new HashMap<>();
        map.put("part-1", "uptime");
        map.put("part-2", request.getParameter("v"));
        String v = (String) map.get("part-2");
        if (plain) {
            v = (String) map.get("part-1");
        }
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }
}

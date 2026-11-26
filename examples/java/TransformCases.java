import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Ara dönüşümler kirliliği korur: URLDecoder.decode, Base64 kodla / çöz (new String(..)),
 * String.valueOf, toString, toCharArray, substring, split, trim, toLowerCase, replace
 * (temizleyici değil), switch / üçlü ifadeyle atama. Etiket, değerin tehlikeli API'ye verildiği
 * satırdadır. SAFE ikizlerde dönüşüm girdinin değerini değil, uzunluğunu / sabiti taşıyor.
 */
public class TransformCases {

    private Connection conn;

    public void base64RoundTrip(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String encoded = java.util.Base64.getEncoder().encodeToString(param.getBytes());
        String bar = new String(java.util.Base64.getDecoder().decode(encoded.getBytes()));
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void commonsBase64(HttpServletRequest request) throws Exception {
        String param = request.getHeader("X-Job");
        byte[] raw = org.apache.commons.codec.binary.Base64.encodeBase64(param.getBytes());
        String bar = new String(org.apache.commons.codec.binary.Base64.decodeBase64(raw));
        Runtime.getRuntime().exec("sh -c run " + bar); // VULN CWE-78
    }

    public void stringChain(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = java.net.URLDecoder.decode(request.getParameter("name"), "UTF-8");
        String bar = String.valueOf(param.toCharArray()).trim().toLowerCase().replace("x", "y");
        response.getWriter().println("Hello " + bar); // VULN CWE-79
    }

    public void lengthOnly(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = request.getParameter("name");
        String bar = String.valueOf(param.length());
        response.getWriter().println("Length " + bar); // SAFE
    }

    public void viaSwitch(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar;
        char target = 'B';
        switch (target) {
            case 'A':
                bar = "a_Value";
                break;
            case 'B':
                bar = param;
                break;
            default:
                bar = "default";
        }
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void viaTernary(HttpServletRequest request) throws Exception {
        String param = request.getParameter("p");
        String bar = param.isEmpty() ? "none" : param.split(" ")[0];
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    public void constantEncoded() throws Exception {
        String bar = java.util.Base64.getEncoder().encodeToString("fixed".getBytes());
        conn.createStatement().execute("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }
}

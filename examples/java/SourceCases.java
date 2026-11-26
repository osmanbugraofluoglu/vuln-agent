import java.sql.Connection;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Dışarıdan gelen veri kaynakları: getHeaders(..).nextElement(), getParameterValues(..)[i],
 * getParameterMap().get(..)[i], getParameterNames().nextElement(), çerez döngüsünde
 * getValue(), getQueryString() + substring / split, getReader(). Etiket, değerin tehlikeli
 * API'ye verildiği satırdadır. SAFE ikizlerde aynı kaynak okunuyor ama hedefe sabit gidiyor.
 */
public class SourceCases {

    private Connection conn;

    public void fromHeaders(HttpServletRequest request) throws Exception {
        String param = "";
        java.util.Enumeration<String> headers = request.getHeaders("X-Account");
        if (headers != null && headers.hasMoreElements()) {
            param = headers.nextElement();
        }
        param = java.net.URLDecoder.decode(param, "UTF-8");
        conn.createStatement().execute("SELECT * FROM a WHERE id = '" + param + "'"); // VULN CWE-89
    }

    public void fromParameterValues(HttpServletRequest request) throws Exception {
        String[] values = request.getParameterValues("tag");
        String param = values != null ? values[0] : "";
        conn.createStatement().execute("SELECT * FROM tags WHERE t = '" + param + "'"); // VULN CWE-89
    }

    public void fromParameterMap(HttpServletRequest request) throws Exception {
        java.util.Map<String, String[]> map = request.getParameterMap();
        String[] values = map.get("color");
        String param = values[0];
        Runtime.getRuntime().exec("sh -c paint " + param); // VULN CWE-78
    }

    public void fromParameterNames(HttpServletRequest request) throws Exception {
        String param = "";
        java.util.Enumeration<String> names = request.getParameterNames();
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            if ("vector".equals(request.getParameter(name))) {
                param = name;
            }
        }
        conn.createStatement().execute("SELECT * FROM v WHERE n = '" + param + "'"); // VULN CWE-89
    }

    public void fromCookie(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String param = "noCookieValueSupplied";
        Cookie[] theCookies = request.getCookies();
        if (theCookies != null) {
            for (Cookie theCookie : theCookies) {
                if (theCookie.getName().equals("prefs")) {
                    param = java.net.URLDecoder.decode(theCookie.getValue(), "UTF-8");
                    break;
                }
            }
        }
        response.getWriter().println("Prefs: " + param); // VULN CWE-79
    }

    public void fromCookieSafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        int count = 0;
        Cookie[] theCookies = request.getCookies();
        if (theCookies != null) {
            for (Cookie theCookie : theCookies) {
                count++;
            }
        }
        response.getWriter().println("Cookies: " + count); // SAFE
    }

    public void fromQueryString(HttpServletRequest request) throws Exception {
        String queryString = request.getQueryString();
        String paramval = "id=";
        int paramLoc = queryString.indexOf(paramval);
        String param = queryString.substring(paramLoc + paramval.length()).split("&")[0];
        conn.createStatement().execute("SELECT * FROM q WHERE id = '" + param + "'"); // VULN CWE-89
    }

    public void fromBody(HttpServletRequest request) throws Exception {
        String body = request.getReader().lines().collect(java.util.stream.Collectors.joining());
        conn.createStatement().execute("SELECT * FROM b WHERE v = '" + body + "'"); // VULN CWE-89
    }

    public void fromBodySafe(HttpServletRequest request) throws Exception {
        long length = request.getReader().lines().count();
        conn.createStatement().execute("SELECT * FROM b WHERE len = " + length); // SAFE
    }
}

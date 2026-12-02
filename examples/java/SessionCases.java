import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

/*
 * Güven sınırı (CWE-501): kullanıcı girdisi denetlenmeden oturuma yazılıyor.
 */
public class SessionCases {

    private static final Set<String> THEMES = Set.of("dark", "light");
    private static final Map<String, String> ROLES = Map.of("r", "reader", "w", "writer");
    private static final Pattern WORD = Pattern.compile("[a-z]{1,10}");

    public void value(HttpServletRequest request) {
        HttpSession session = request.getSession();
        session.setAttribute("theme", request.getParameter("t")); // VULN CWE-501
    }

    public void key(HttpServletRequest request) {
        request.getSession().setAttribute(request.getParameter("k"), "10"); // VULN CWE-501
    }

    public void putValue(HttpServletRequest request) {
        String v = request.getHeader("X-Theme");
        request.getSession(true).putValue("theme", v); // VULN CWE-501
    }

    public void joined(HttpServletRequest request, HttpSession session) {
        session.setAttribute("theme", "t-" + request.getParameter("t")); // VULN CWE-501
    }

    public void viaHelper(HttpServletRequest request) {
        store(request.getSession(), request.getParameter("t"));
    }

    private void store(HttpSession session, String v) {
        session.setAttribute("theme", v); // VULN CWE-501
    }

    public void partial(HttpServletRequest request) {
        String v = request.getParameter("t");
        if (WORD.matcher(v).find()) {
            request.getSession().setAttribute("theme", v); // VULN CWE-501
        }
    }

    public void constant(HttpServletRequest request) {
        request.getSession().setAttribute("theme", "dark"); // SAFE
    }

    public void number(HttpServletRequest request) {
        request.getSession().setAttribute("size", Integer.parseInt(request.getParameter("n"))); // SAFE
    }

    public void allowed(HttpServletRequest request) {
        String v = request.getParameter("t");
        if (!THEMES.contains(v)) {
            return;
        }
        request.getSession().setAttribute("theme", v); // SAFE
    }

    public void table(HttpServletRequest request) {
        String role = ROLES.getOrDefault(request.getParameter("r"), "reader");
        request.getSession().setAttribute("role", role); // SAFE
    }

    public void regex(HttpServletRequest request) {
        String v = request.getParameter("t");
        if (!v.matches("[a-z]{1,10}")) {
            throw new IllegalArgumentException("t");
        }
        request.getSession().setAttribute("theme", v); // SAFE
    }

    public void compiled(HttpServletRequest request) {
        String v = request.getParameter("t");
        if (WORD.matcher(v).matches()) {
            request.getSession().setAttribute("theme", v); // SAFE
        }
    }

    public void parameterOnly(HttpSession session, String label) {
        session.setAttribute("label", "l-" + label); // SAFE
    }

    public void requestScope(HttpServletRequest request) {
        request.setAttribute("theme", request.getParameter("t")); // SAFE
    }
}

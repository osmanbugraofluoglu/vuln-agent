import java.sql.Connection;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.codecs.Codec;
import org.springframework.web.util.HtmlUtils;

/*
 * Kodlayıcılar sadece kendi bağlamını temizler: HTML kodlayıcı XSS'i temizler, SQL / komut /
 * LDAP'ı temizlemez. Her kodlayıcının uygun (SAFE) ve uygun olmayan (VULN) hedefi var.
 */
public class EncoderCases {

    private Connection conn;
    private DirContext ctx;
    private Codec codec;

    public void encEsapiHtml(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = ESAPI.encoder().encodeForHTML(request.getParameter("p"));
        response.getWriter().println("<p>" + bar + "</p>"); // SAFE
    }

    public void encEsapiHtmlInSql(HttpServletRequest request) throws Exception {
        String bar = ESAPI.encoder().encodeForHTML(request.getParameter("p"));
        conn.createStatement().executeQuery("SELECT * FROM t WHERE id = " + bar); // VULN CWE-89
    }

    public void encEsapiSql(HttpServletRequest request) throws Exception {
        String bar = ESAPI.encoder().encodeForSQL(codec, request.getParameter("p"));
        conn.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + bar + "'"); // SAFE
    }

    public void encEsapiSqlInHtml(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String bar = ESAPI.encoder().encodeForSQL(codec, request.getParameter("p"));
        response.getWriter().println("<p>" + bar + "</p>"); // VULN CWE-79
    }

    public void encEsapiLdap(HttpServletRequest request) throws Exception {
        String f = "(uid=" + ESAPI.encoder().encodeForLDAP(request.getParameter("u")) + ")";
        ctx.search("ou=people", f, new SearchControls()); // SAFE
    }

    public void encHtmlInLdap(HttpServletRequest request) throws Exception {
        String f = "(uid=" + HtmlUtils.htmlEscape(request.getParameter("u")) + ")";
        ctx.search("ou=people", f, new SearchControls()); // VULN CWE-90
    }

    public void encEsapiOs(HttpServletRequest request) throws Exception {
        String arg = ESAPI.encoder().encodeForOS(codec, request.getParameter("a"));
        Runtime.getRuntime().exec("sh -c tool " + arg); // SAFE
    }

    public void encHtmlInOs(HttpServletRequest request) throws Exception {
        String arg = StringEscapeUtils.escapeHtml4(request.getParameter("a"));
        Runtime.getRuntime().exec("sh -c tool " + arg); // VULN CWE-78
    }

    public void encOwaspAndSpring(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println("<p>" + Encode.forHtml(request.getParameter("p")) + "</p>"); // SAFE
        response.getWriter().println("<p>" + HtmlUtils.htmlEscape(request.getParameter("p")) + "</p>"); // SAFE
        response.getWriter().println("<p>" + StringEscapeUtils.escapeHtml4(request.getParameter("p")) + "</p>"); // SAFE
    }
}

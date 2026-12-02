import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.xpath.XPath;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.esapi.ESAPI;

/*
 * XML kaçışlaması tırnakları kodladığı için XPath metin sabitini de korur; HTML kaçışlaması (tek tırnağı
 * kodlamaz) ve diğer türler için yetmez.
 */
public class XmlEscapeCases {

    private XPath xpath;

    public void plain(HttpServletRequest request, Object doc) throws Exception {
        xpath.evaluate("//u[n='" + request.getParameter("n") + "']", doc); // VULN CWE-643
    }

    public void xml(HttpServletRequest request, Object doc) throws Exception {
        String n = StringEscapeUtils.escapeXml(request.getParameter("n"));
        xpath.evaluate("//u[n='" + n + "']", doc); // SAFE
    }

    public void xml10(HttpServletRequest request, Object doc) throws Exception {
        xpath.evaluate("//u[n='" + StringEscapeUtils.escapeXml10(request.getParameter("n")) + "']", doc); // SAFE
    }

    public void xml11(HttpServletRequest request, Object doc) throws Exception {
        String n = org.apache.commons.lang3.StringEscapeUtils.escapeXml11(request.getParameter("n"));
        xpath.evaluate("//u[n='" + n + "']", doc); // SAFE
    }

    public void lang2(HttpServletRequest request, Object doc) throws Exception {
        String n = org.apache.commons.lang.StringEscapeUtils.escapeXml(request.getParameter("n"));
        xpath.evaluate("//u[n='" + n + "']", doc); // SAFE
    }

    public void esapi(HttpServletRequest request, Object doc) throws Exception {
        String n = ESAPI.encoder().encodeForXPath(request.getParameter("n"));
        xpath.evaluate("//u[n='" + n + "']", doc); // SAFE
    }

    public void html(HttpServletRequest request, Object doc) throws Exception {
        String n = StringEscapeUtils.escapeHtml4(request.getParameter("n"));
        xpath.evaluate("//u[n='" + n + "']", doc); // VULN CWE-643
    }

    public void output(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().println("<p>" + StringEscapeUtils.escapeXml10(request.getParameter("n")) + "</p>"); // SAFE
    }

    public void command(HttpServletRequest request) throws IOException {
        Runtime.getRuntime().exec("sh -c " + StringEscapeUtils.escapeXml(request.getParameter("n"))); // VULN CWE-78
    }
}

package bench;

import java.io.PrintWriter;
import org.springframework.web.util.HtmlUtils;

public class HtmlRenderer {

    // Reflected XSS: the name is written into the page unencoded.
    public void renderRaw(PrintWriter out, String name) {
        out.println("<html><body><h1>Hello " + name + "</h1></body></html>"); // VULN CWE-79
    }

    // Insufficient sanitization: only a literal lowercase <script> tag is removed, so <img onerror=...> and <ScRiPt> work. Still vulnerable.
    public void renderStripped(PrintWriter out, String name) {
        String cleaned = name.replace("<script>", "").replace("</script>", "");
        out.println("<html><body><h1>Hello " + cleaned + "</h1></body></html>"); // VULN CWE-79
    }

    // Safe twin: HTML entity encoding before output.
    public void renderEscaped(PrintWriter out, String name) {
        String safe = HtmlUtils.htmlEscape(name);
        out.println("<html><body><h1>Hello " + safe + "</h1></body></html>"); // SAFE
    }

    // Safe twin: a number cannot carry markup.
    public void renderNumber(PrintWriter out, int value) {
        out.println("<html><body><h1>Visitor #" + value + "</h1></body></html>"); // SAFE
    }
}

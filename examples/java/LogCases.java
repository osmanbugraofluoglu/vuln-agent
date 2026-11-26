import javax.servlet.http.HttpServletRequest;
import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/*
 * Günlük (log) enjeksiyonu (CWE-117) örnekleri: dışarıdan gelen değer satır sonları
 * temizlenmeden günlüğe yazılıyor; saldırgan sahte kayıt satırları ekleyebilir. Etiket,
 * değerin günlük çağrısına verildiği satırdadır. SAFE ikizler CR / LF'yi siliyor ya da
 * değeri kodluyor (Encode.forJava).
 */
public class LogCases {

    private static final Logger log = LoggerFactory.getLogger(LogCases.class);
    private static final java.util.logging.Logger AUDIT = java.util.logging.Logger.getLogger("audit");

    public void loginFailed(HttpServletRequest request) {
        log.warn("Failed login for user " + request.getParameter("user")); // VULN CWE-117
    }

    public void loginFailedSafe(HttpServletRequest request) {
        String user = request.getParameter("user").replaceAll("[\r\n]", "_");
        log.warn("Failed login for user " + user); // SAFE
    }

    @GetMapping("/find")
    public void logQuery(@RequestParam String q) {
        log.info("Search query: {}", q); // VULN CWE-117
    }

    @GetMapping("/find-safe")
    public void logQuerySafe(@RequestParam String q) {
        log.info("Search query: {}", Encode.forJava(q)); // SAFE
    }

    public void exportRequested(HttpServletRequest request) {
        AUDIT.info("Export requested by " + request.getHeader("X-User")); // VULN CWE-117
    }

    public void exportRequestedSafe(HttpServletRequest request) {
        AUDIT.info("Export requested by " + request.getHeader("X-User").replace("\n", " ").replace("\r", " ")); // SAFE
    }
}

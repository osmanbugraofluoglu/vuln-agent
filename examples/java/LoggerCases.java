import java.util.logging.Level;
import java.util.logging.Logger;
import javax.servlet.http.HttpServletRequest;
import org.slf4j.LoggerFactory;

/*
 * Günlük kitaplıkları (Java): alan üzerinden, zincirle ya da başka sınıfın günlüğüyle.
 */
public class LoggerCases {

    private static final Logger JUL = Logger.getLogger("a");

    public void jul(HttpServletRequest request) {
        JUL.log(Level.WARNING, "name " + request.getParameter("n")); // VULN CWE-117
        this.JUL.warning("name " + request.getParameter("n")); // VULN CWE-117
    }

    public void shared(HttpServletRequest request) {
        Support.LOGGER.info("name " + request.getParameter("n")); // VULN CWE-117
    }

    public void chain(HttpServletRequest request) {
        LoggerFactory.getLogger(LoggerCases.class).warn("name " + request.getParameter("n")); // VULN CWE-117
    }

    public void fluent(HttpServletRequest request) {
        LoggerFactory.getLogger("x").atInfo().log("name " + request.getParameter("n")); // VULN CWE-117
    }

    public void safe(HttpServletRequest request) {
        JUL.log(Level.WARNING, "failed"); // SAFE
        Support.LOGGER.info("name " + request.getParameter("n").replaceAll("[\r\n]", "_")); // SAFE
        Support.BOARD.info("name " + request.getParameter("n")); // SAFE
    }
}

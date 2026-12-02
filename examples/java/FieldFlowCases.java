import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

/*
 * Sınıf alanı üzerinden akış (Java).
 */
public class FieldFlowCases {

    private String data;
    private String fixedData;
    private String overwritten;
    private static String command;

    public void read(HttpServletRequest request) {
        this.data = request.getParameter("v");
        fixedData = "uptime";
        overwritten = request.getParameter("w");
        command = request.getHeader("X-Cmd");
    }

    public void run() throws IOException {
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void runStatic() throws IOException {
        Runtime.getRuntime().exec("sh -c " + command); // VULN CWE-78
    }

    public void runFixed() throws IOException {
        Runtime.getRuntime().exec(fixedData); // SAFE
    }

    public void runOverwritten() throws IOException {
        overwritten = "df";
        Runtime.getRuntime().exec(overwritten); // SAFE
    }

    public void runShadow() throws IOException {
        String data = "w";
        Runtime.getRuntime().exec(data); // SAFE
    }

    static class Other {
        private String data = "uptime";

        void run() throws IOException {
            Runtime.getRuntime().exec(data); // SAFE
        }
    }
}

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;

/*
 * Varlık kontrolü (file.exists(), Files.exists) yolu doğrulamaz.
 */
public class ExistsCheckCases {

    private static final String DIR = "/srv/data/";

    public void early(HttpServletRequest request) throws IOException {
        File f = new File(DIR, request.getParameter("f"));
        if (!f.exists()) {
            return;
        }
        new FileInputStream(f).close(); // VULN CWE-22
    }

    public String inside(HttpServletRequest request) throws IOException {
        Path p = Paths.get(DIR + request.getParameter("f"));
        if (Files.exists(p) && Files.isRegularFile(p)) {
            return Files.readString(p); // VULN CWE-22
        }
        return "";
    }

    public String ternary(HttpServletRequest request) throws IOException {
        String name = request.getParameter("f");
        return new File(name).exists() ? Files.readString(Paths.get(name)) : ""; // VULN CWE-22
    }

    public String helper(HttpServletRequest request) throws IOException {
        String name = DIR + request.getParameter("f");
        if (!present(name)) {
            throw new IOException("f");
        }
        return Files.readString(Paths.get(name)); // VULN CWE-22
    }

    private static boolean present(String p) {
        return new File(p).exists(); // VULN CWE-22
    }

    public String safe(HttpServletRequest request) throws IOException {
        Path p = Paths.get(DIR, request.getParameter("f")).normalize();
        if (!p.startsWith(DIR) || !Files.exists(p)) {
            return "";
        }
        return Files.readString(p); // SAFE
    }

    public String constant() throws IOException {
        File f = new File(DIR, "a.txt");
        return f.exists() ? Files.readString(f.toPath()) : ""; // SAFE
    }
}

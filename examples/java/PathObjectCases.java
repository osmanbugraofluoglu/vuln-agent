import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Kirli yolla dosya nesnesi oluşturmak tek başına CWE-22. Nesne sonradan bir dosya işlemine ya da
 * doğrulamaya gidiyorsa karar oradadır (aynı açık iki kez raporlanmaz).
 */
public class PathObjectCases {

    private static final String DIR = "/srv/data/";

    public boolean single(HttpServletRequest request) {
        File f = new File(request.getParameter("f")); // VULN CWE-22
        return f.exists();
    }

    public boolean joined(HttpServletRequest request) {
        File f = new File(new File(DIR), request.getParameter("f")); // VULN CWE-22
        return f.canRead();
    }

    public long parent(HttpServletRequest request) {
        return new File(request.getParameter("d"), "data.txt").length(); // VULN CWE-22
    }

    public boolean paths(HttpServletRequest request) {
        Path p = Paths.get(DIR, request.getParameter("f")); // VULN CWE-22
        return p.toFile().delete();
    }

    public boolean of(HttpServletRequest request) {
        return Path.of(DIR + request.getParameter("f")).toFile().exists(); // VULN CWE-22
    }

    public boolean uri(HttpServletRequest request) throws Exception {
        URI u = new URI("file", null, DIR + request.getParameter("f"), null, null);
        File f = new File(u); // VULN CWE-22
        return f.isFile();
    }

    public void stream(HttpServletRequest request) throws IOException {
        FileOutputStream out = new FileOutputStream(new File(DIR, request.getParameter("f")), false); // VULN CWE-22
        out.close();
    }

    public void streamName(HttpServletRequest request) throws IOException {
        FileOutputStream out = new FileOutputStream(DIR + request.getParameter("f"), false); // VULN CWE-22
        out.close();
    }

    public void random(HttpServletRequest request) throws IOException {
        File f = new File(DIR, request.getParameter("f"));
        RandomAccessFile raf = new RandomAccessFile(f, "r"); // VULN CWE-22
        raf.close();
    }

    public boolean helper(HttpServletRequest request) {
        return present(request.getParameter("f"));
    }

    private boolean present(String name) {
        return new File(DIR + name).exists(); // VULN CWE-22
    }

    public boolean half(HttpServletRequest request) {
        File f = new File(DIR, request.getParameter("f")); // VULN CWE-22
        return f.getPath().startsWith(DIR) && f.exists();
    }

    public boolean constant() {
        return new File(DIR, "data.txt").exists(); // SAFE
    }

    public boolean leaf(HttpServletRequest request) {
        String name = new File(request.getParameter("f")).getName(); // SAFE
        return new File(DIR, name).exists(); // SAFE
    }

    public boolean leafVar(HttpServletRequest request) {
        Path given = Paths.get(request.getParameter("f")); // SAFE
        String name = given.getFileName().toString();
        return Paths.get(DIR, name).toFile().exists(); // SAFE
    }

    public boolean guarded(HttpServletRequest request) throws IOException {
        File f = new File(DIR, request.getParameter("f")); // SAFE
        String full = f.getCanonicalPath();
        if (!full.startsWith(DIR)) {
            throw new IOException("path");
        }
        return f.exists();
    }

    public boolean guardedPath(HttpServletRequest request) throws IOException {
        Path p = Paths.get(DIR, request.getParameter("f")).normalize(); // SAFE
        if (!p.startsWith(DIR)) {
            throw new IOException("path");
        }
        return p.toFile().exists();
    }

    public boolean matched(HttpServletRequest request) throws IOException {
        String name = request.getParameter("f");
        if (!name.matches("[a-z]{1,12}")) {
            throw new IOException("name");
        }
        return new File(DIR, name).exists(); // SAFE
    }

    public PathObjectCases(String configured) {
        File f = new File(configured, "app.log"); // SAFE
        f.setReadable(true);
    }

    public boolean checkedByCaller(HttpServletRequest request) throws IOException {
        File f = locate(request.getParameter("f"));
        String full = f.getCanonicalPath();
        if (!full.startsWith(DIR)) {
            throw new IOException("path");
        }
        return f.exists();
    }

    private File locate(String name) {
        return new File(DIR, name); // SAFE
    }
}

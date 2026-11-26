import java.sql.Connection;
import javax.servlet.http.HttpServletRequest;

/*
 * Nesne / yapıcı üzerinden akış: kirli değerle oluşturulan nesne kirlidir (new File(kirli) -> f;
 * f'yi açan new FileInputStream(f) / new FileReader(f) / new FileOutputStream(f) /
 * Files.readAllBytes(f.toPath()) hedeftir; new StringBuilder(kirli) metni taşır). Türler
 * bilerek tam adla (java.io.File ...) yazıldı. Etiket, nesnenin tehlikeli API'ye verildiği
 * satırdadır. SAFE ikizler sabit yol / sadece dosya adı kullanıyor.
 */
public class ObjectFlowCases {

    private static final String UPLOAD_DIR = "/var/uploads/";
    private Connection conn;

    public void readUpload(HttpServletRequest request) throws Exception {
        java.io.File f = new java.io.File(UPLOAD_DIR + request.getParameter("file"));
        java.io.FileInputStream in = new java.io.FileInputStream(f); // VULN CWE-22
        in.close();
    }

    public void readUploadSafe(HttpServletRequest request) throws Exception {
        String name = java.nio.file.Paths.get(request.getParameter("file")).getFileName().toString();
        java.io.File f = new java.io.File(UPLOAD_DIR + name);
        java.io.FileInputStream in = new java.io.FileInputStream(f); // SAFE
        in.close();
    }

    public void writeExport(HttpServletRequest request) throws Exception {
        java.io.File target = new java.io.File(UPLOAD_DIR, request.getHeader("X-Export-Name"));
        java.io.FileOutputStream out = new java.io.FileOutputStream(target); // VULN CWE-22
        out.close();
    }

    public byte[] readDocument(HttpServletRequest request) throws Exception {
        java.io.File doc = new java.io.File(request.getParameter("doc"));
        return java.nio.file.Files.readAllBytes(doc.toPath()); // VULN CWE-22
    }

    public byte[] readFixedDocument() throws Exception {
        java.io.File doc = new java.io.File(UPLOAD_DIR, "terms.txt");
        return java.nio.file.Files.readAllBytes(doc.toPath()); // SAFE
    }

    public void readNotes(HttpServletRequest request) throws Exception {
        java.io.FileReader reader = new java.io.FileReader(new java.io.File(UPLOAD_DIR, request.getParameter("note"))); // VULN CWE-22
        reader.close();
    }

    public void filterRows(HttpServletRequest request) throws Exception {
        java.lang.StringBuilder where = new java.lang.StringBuilder(request.getParameter("filter"));
        conn.createStatement().executeQuery("SELECT * FROM rows WHERE " + where); // VULN CWE-89
    }

    public void filterRowsSafe(HttpServletRequest request) throws Exception {
        java.lang.StringBuilder where = new java.lang.StringBuilder("active = 1");
        conn.createStatement().executeQuery("SELECT * FROM rows WHERE " + where); // SAFE
    }

    public void runTool(HttpServletRequest request) throws Exception {
        java.lang.ProcessBuilder pb = new java.lang.ProcessBuilder("sh", "-c", "tool " + request.getParameter("arg")); // VULN CWE-78
        pb.start();
    }
}

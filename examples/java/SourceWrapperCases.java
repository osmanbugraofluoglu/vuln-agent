import com.acme.web.ParamBag;
import java.io.IOException;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;

/*
 * Kaynak sarmalayıcı: yapıcısına istek nesnesi verilen, sınıfı programda tanımlı olmayan nesnenin
 * okuma metotları (get*, read*, param* ..) girdi kaynağıdır. Sınıf programdaysa gövdesine bakılır.
 */
public class SourceWrapperCases {

    private static final Set<String> TOOLS = Set.of("uptime", "df");
    private ParamBag shared;

    public void local(HttpServletRequest request) throws IOException {
        ParamBag bag = new ParamBag(request);
        String v = bag.getField("v");
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void qualified(HttpServletRequest req) throws IOException {
        com.acme.web.Holder bag = new com.acme.web.Holder("x", req);
        Runtime.getRuntime().exec(bag.readField("v")); // VULN CWE-78
    }

    public void inline(HttpServletRequest request) throws IOException {
        String v = new ParamBag(request).param("v");
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void shortName(HttpServletRequest request) throws IOException {
        ParamBag bag = new ParamBag(request);
        Runtime.getRuntime().exec(bag.get("v")); // VULN CWE-78
    }

    public void assignedField(HttpServletRequest request) throws IOException {
        shared = new ParamBag(request);
        String v = shared.getField("v");
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void reassigned(HttpServletRequest request) throws IOException {
        ParamBag bag = new ParamBag(request);
        String v = bag.getField("v");
        v = "uptime";
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void allowed(HttpServletRequest request) throws IOException {
        ParamBag bag = new ParamBag(request);
        String v = bag.getField("v");
        if (!TOOLS.contains(v)) {
            return;
        }
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void notRequest(String title) throws IOException {
        ParamBag bag = new ParamBag(title.length());
        Runtime.getRuntime().exec(bag.getField("v")); // SAFE
    }

    public void notInput(HttpServletRequest request) throws IOException {
        ParamBag bag = new ParamBag(request);
        Runtime.getRuntime().exec(bag.getContextPath()); // SAFE
    }

    public void ownConstant(HttpServletRequest request) throws IOException {
        FixedBag bag = new FixedBag(request);
        Runtime.getRuntime().exec(bag.getField("v")); // SAFE
    }

    public void ownReading(HttpServletRequest request) throws IOException {
        ReadingBag bag = new ReadingBag(request);
        Runtime.getRuntime().exec(bag.getField("v")); // VULN CWE-78
    }
}

class FixedBag {
    FixedBag(HttpServletRequest request) {
    }

    String getField(String name) {
        return "uptime";
    }
}

class ReadingBag {
    private final HttpServletRequest request;

    ReadingBag(HttpServletRequest request) {
        this.request = request;
    }

    String getField(String name) {
        return request.getParameter(name);
    }
}

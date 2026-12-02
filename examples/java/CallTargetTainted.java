import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

/*
 * Çağrı hedefi çözümleme 1/2: yardımcı metotlar kirli veriyi geri döndürür. Aynı adlı metotlar
 * CallTargetConstant.java'da sabit döndürür; iki dosya birbirini etkilememeli.
 */
public class CallTargetTainted {

    private final TaintedPicker picker = new TaintedPicker();

    public void own(HttpServletRequest request) throws IOException {
        String v = pickValue(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void ownThis(HttpServletRequest request) throws IOException {
        String v = this.pickValue(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void created(HttpServletRequest request) throws IOException {
        String v = new Inner().pickNested(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void field(HttpServletRequest request) throws IOException {
        String v = picker.pickTyped(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void viaInterface(HttpServletRequest request, TaintedSource source) throws IOException {
        String v = source.pickVirtual(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void inferred(HttpServletRequest request) throws IOException {
        String v = make().pickTyped(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    private TaintedPicker make() {
        return picker;
    }

    private String pickValue(String raw) {
        return raw;
    }

    private class Inner {
        String pickNested(String raw) {
            return pickValue(raw);
        }
    }
}

class TaintedPicker {
    String pickTyped(String raw) {
        return raw;
    }
}

interface TaintedSource {
    String pickVirtual(String raw);
}

class TaintedSourceImpl implements TaintedSource {
    public String pickVirtual(String raw) {
        return raw;
    }
}

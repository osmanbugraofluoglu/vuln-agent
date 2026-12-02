import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

/*
 * Çağrı hedefi çözümleme 2/2: CallTargetTainted.java ile aynı adlı yardımcılar burada sabit
 * döndürür; diğer dosyadaki metotlar yüzünden bulgu çıkmamalı.
 */
public class CallTargetConstant {

    private final ConstantPicker picker = new ConstantPicker();

    public void own(HttpServletRequest request) throws IOException {
        String v = pickValue(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void ownThis(HttpServletRequest request) throws IOException {
        String v = this.pickValue(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void created(HttpServletRequest request) throws IOException {
        String v = new Inner().pickNested(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void field(HttpServletRequest request) throws IOException {
        String v = picker.pickTyped(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void viaInterface(HttpServletRequest request, ConstantSource source) throws IOException {
        String v = source.pickVirtual(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void inferred(HttpServletRequest request) throws IOException {
        String v = make().pickTyped(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    private ConstantPicker make() {
        return picker;
    }

    private String pickValue(String raw) {
        return "uptime";
    }

    private class Inner {
        String pickNested(String raw) {
            return pickValue(raw);
        }
    }
}

class ConstantPicker {
    String pickTyped(String raw) {
        return "uptime";
    }
}

interface ConstantSource {
    String pickVirtual(String raw);
}

class ConstantSourceImpl implements ConstantSource {
    public String pickVirtual(String raw) {
        return "uptime";
    }
}

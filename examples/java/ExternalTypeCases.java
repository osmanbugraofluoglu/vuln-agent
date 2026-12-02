import com.acme.parts.Widget;
import java.io.IOException;
import java.util.Properties;
import javax.servlet.http.HttpServletRequest;

/*
 * Programda tanımı olmayan türdeki nesnede çağrı: uygulaması görünmediğinden sonuç argümanının
 * değerini taşır. Argüman sabitse ya da tür bilinen bir kütüphaneninse temiz. Yerel sınıftaki aynı
 * adlı metotlar kendi kendini çağırma sayılmaz.
 */
public class ExternalTypeCases {

    private Widget widget;

    public void tainted(HttpServletRequest request) throws IOException {
        String v = widget.handle(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void constant(HttpServletRequest request) throws IOException {
        String v = widget.handle("uptime");
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void throughLocal(HttpServletRequest request) throws IOException {
        String v = handle(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    // Aynı ad ve parametre sayısı: widget.handle kendi kendini çağırma değildir
    private String handle(String raw) {
        Widget local = widget;
        return local.handle(raw);
    }

    public void throughInner(HttpServletRequest request) throws IOException {
        String v = new Inner().process(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void throughInnerConstant(HttpServletRequest request) throws IOException {
        String v = new Fixed().process(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    private class Inner {
        String process(String raw) {
            com.acme.parts.Gadget gadget = new com.acme.parts.Gadget();
            return gadget.process(raw);
        }
    }

    private class Fixed {
        String process(String raw) {
            com.acme.parts.Gadget gadget = new com.acme.parts.Gadget();
            return gadget.process("uptime");
        }
    }

    public void declaredOnly(HttpServletRequest request, Converter converter) throws IOException {
        String v = converter.convert(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // VULN CWE-78
    }

    public void knownLibrary(HttpServletRequest request, Properties commands) throws IOException {
        String v = commands.getProperty(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }

    public void lookup(HttpServletRequest request) throws IOException {
        String v = widget.findCommand(request.getParameter("v"));
        Runtime.getRuntime().exec(v); // SAFE
    }
}

interface Converter {
    String convert(String raw);
}

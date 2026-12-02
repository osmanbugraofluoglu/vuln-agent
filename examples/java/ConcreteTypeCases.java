import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

/*
 * Soyut sınıf / arayüz çağrısı, değişkene atanan somut türle çözülür.
 */
public class ConcreteTypeCases {

    public void dirty(HttpServletRequest request) throws IOException {
        ConcreteBase b = new ConcreteRun();
        b.action(request.getParameter("v"));
    }

    public void clean() throws IOException {
        ConcreteBase b = new ConcreteFixed();
        b.action("uptime");
    }

    public void later(HttpServletRequest request) throws IOException {
        ConcretePicker p = null;
        p = new FixedPicker();
        Runtime.getRuntime().exec(p.pick(request.getParameter("v"))); // SAFE
    }

    public void pickDirty(HttpServletRequest request) throws IOException {
        ConcretePicker p = new EchoPicker();
        Runtime.getRuntime().exec(p.pick(request.getParameter("v"))); // VULN CWE-78
    }

    public void ambiguous(HttpServletRequest request, boolean flag) throws IOException {
        ConcretePicker p = new FixedPicker();
        if (flag) {
            p = new EchoPicker();
        }
        Runtime.getRuntime().exec(p.pick(request.getParameter("v"))); // VULN CWE-78
    }

    public void anonymous(HttpServletRequest request) throws IOException {
        ConcretePicker p = new FixedPicker() {
            public String pick(String s) {
                return s;
            }
        };
        Runtime.getRuntime().exec(p.pick(request.getParameter("v"))); // VULN CWE-78
    }
}

abstract class ConcreteBase {
    abstract void action(String data) throws IOException;
}

class ConcreteRun extends ConcreteBase {
    void action(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // VULN CWE-78
    }
}

class ConcreteFixed extends ConcreteBase {
    void action(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // SAFE
    }
}

interface ConcretePicker {
    String pick(String s);
}

class EchoPicker implements ConcretePicker {
    public String pick(String s) {
        return s;
    }
}

class FixedPicker implements ConcretePicker {
    public String pick(String s) {
        return "uptime";
    }
}

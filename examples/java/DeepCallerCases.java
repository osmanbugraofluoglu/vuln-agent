import java.io.IOException;
import javax.servlet.http.HttpServletRequest;

/*
 * "Her çağıran temiz" birden çok seviyede (Java).
 */
public class DeepCallerCases {

    public void clean() throws IOException {
        String data = "uptime";
        DeepA1.sink(data);
    }

    public void dirty(HttpServletRequest request) throws IOException {
        DeepB1.sink(request.getParameter("v"));
    }

    public void mixedClean() throws IOException {
        DeepC1.sink("df");
    }

    public void mixedDirty(HttpServletRequest request) throws IOException {
        DeepC1.sink(request.getParameter("v"));
    }

    public void loop() throws IOException {
        DeepD.down("w", 3);
    }
}

class DeepA1 {
    static void sink(String data) throws IOException {
        DeepA2.sink(data);
    }
}

class DeepA2 {
    static void sink(String data) throws IOException {
        DeepA3.sink(data);
    }
}

class DeepA3 {
    static void sink(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // SAFE
    }
}

class DeepB1 {
    static void sink(String data) throws IOException {
        DeepB2.sink(data);
    }
}

class DeepB2 {
    static void sink(String data) throws IOException {
        DeepB3.sink(data);
    }
}

class DeepB3 {
    static void sink(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // VULN CWE-78
    }
}

class DeepC1 {
    static void sink(String data) throws IOException {
        DeepC2.sink(data);
    }
}

class DeepC2 {
    static void sink(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // VULN CWE-78
    }
}

class DeepD {
    static void down(String data, int n) throws IOException {
        if (n > 0) {
            down(data, n - 1);
        }
        Runtime.getRuntime().exec("sh -c " + data); // SAFE
    }
}

class DeepE1 {
    static void sink(String data) throws IOException {
        DeepE2.sink(data);
    }
}

class DeepE2 {
    static void sink(String data) throws IOException {
        Runtime.getRuntime().exec("sh -c " + data); // VULN CWE-78
    }
}

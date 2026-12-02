import java.sql.DriverManager;
import javax.crypto.spec.SecretKeySpec;

/*
 * Sabit parola / anahtarın izlenmesi (Java).
 */
public class ConstTraceCases {

    public void copy(String url) throws Exception {
        String data = "Winter-2207!";
        String data2 = data;
        DriverManager.getConnection(url, "svc", data2); // VULN CWE-798
    }

    public void branches(String url, boolean flag) throws Exception {
        String data;
        if (flag) {
            data = "Winter-2207!";
        } else {
            data = "Summer-2207!";
        }
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
    }

    public void branchInput(String url, boolean flag) throws Exception {
        String data;
        if (flag) {
            data = "Winter-2207!";
        } else {
            data = System.getenv("DB_PW");
        }
        DriverManager.getConnection(url, "svc", data); // SAFE
    }

    public void otherClass(String url) throws Exception {
        String data = "Winter-2207!";
        ConstHopA.sink(url, data);
    }

    public void otherClassInput(String url) throws Exception {
        ConstHopSafe.sink(url, System.getenv("DB_PW"));
    }

    public void implementation(String url) throws Exception {
        ConstTarget t = new ConstTargetImpl();
        t.action(url, "Winter-2207!");
    }

    public void key() {
        ConstHopKey.sink("0123456789abcdef");
    }
}

class ConstHopA {
    static void sink(String url, String data) throws Exception {
        ConstHopB.sink(url, data);
    }
}

class ConstHopB {
    static void sink(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
    }
}

class ConstHopSafe {
    static void sink(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // SAFE
    }
}

interface ConstTarget {
    void action(String url, String data) throws Exception;
}

class ConstTargetImpl implements ConstTarget {
    public void action(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
    }
}

class ConstTargetOther implements ConstTarget {
    public void action(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // SAFE
    }
}

class ConstHopKey {
    static void sink(String data) {
        new SecretKeySpec(data.getBytes(), "AES"); // VULN CWE-321
    }
}

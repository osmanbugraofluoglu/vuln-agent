import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.PasswordAuthentication;
import java.sql.DriverManager;
import java.util.Properties;
import javax.crypto.spec.SecretKeySpec;

/*
 * Boş metin / null başlangıç değeri sır değildir.
 */
public class EmptySecretCases {

    public void emptyThenRead() throws Exception {
        String data;
        data = "";
        try {
            InputStreamReader isr = new InputStreamReader(System.in, "UTF-8");
            BufferedReader br = new BufferedReader(isr);
            data = br.readLine();
        } catch (IOException e) {
            System.out.println("x");
        }
        SecretKeySpec k = new SecretKeySpec(data.getBytes("UTF-8"), "AES"); // SAFE
    }

    public void nullThenRead(String url) throws Exception {
        String data = null;
        try {
            data = new BufferedReader(new InputStreamReader(System.in)).readLine();
        } finally {
            System.out.println("x");
        }
        DriverManager.getConnection(url, "svc", data); // SAFE
        new PasswordAuthentication("svc", data.toCharArray()); // SAFE
    }

    public void properties(String url) throws Exception {
        String data = "";
        Properties p = new Properties();
        try (FileInputStream in = new FileInputStream("app.properties")) {
            p.load(in);
            data = p.getProperty("password");
        }
        DriverManager.getConnection(url, "svc", data); // SAFE
        new SecretKeySpec(data.getBytes(), "AES"); // SAFE
    }

    public void onlyEmpty(String url) throws Exception {
        String data = "";
        DriverManager.getConnection(url, "svc", data); // SAFE
        new SecretKeySpec("".getBytes(), "AES"); // SAFE
        new SecretKeySpec(data.getBytes(), "AES"); // SAFE
    }

    public void passed(String url) throws Exception {
        String data = "";
        try {
            data = new BufferedReader(new InputStreamReader(System.in)).readLine();
        } catch (IOException e) {
            data = null;
        }
        EmptyHop.sink(url, data);
    }

    public void returned(String url) throws Exception {
        String data = EmptyHop.read();
        DriverManager.getConnection(url, "svc", data); // SAFE
        new SecretKeySpec(EmptyHop.read().getBytes(), "AES"); // SAFE
    }

    public void holder(String url) throws Exception {
        String password = "";
        password = System.getenv("DB_PW");
        char[] secret = {};
        DriverManager.getConnection(url, "svc", password); // SAFE
    }

    public void emptyThenFixed(String url) throws Exception {
        String data = "";
        data = "Winter-2207!";
        DriverManager.getConnection(url, "svc", data); // VULN CWE-798
        new SecretKeySpec(data.getBytes(), "AES"); // VULN CWE-321
    }
}

class EmptyHop {
    static void sink(String url, String data) throws Exception {
        DriverManager.getConnection(url, "svc", data); // SAFE
        new SecretKeySpec(data.getBytes(), "AES"); // SAFE
    }

    static String read() {
        String data = "";
        try {
            data = new BufferedReader(new InputStreamReader(System.in)).readLine();
        } catch (IOException e) {
            System.out.println("x");
        }
        return data;
    }
}

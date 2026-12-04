import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/*
 * Dosyadan yüklenen ayar (Properties.load) sonrası getProperty dış girdidir; aynı metotta load yoksa
 * (parametreyle gelen / başka yerde kurulan ayar nesnesi) kaynak sayılmaz.
 */
public class PropertiesSourceCases {

    public void loaded() throws IOException {
        Properties props = new Properties();
        try (FileInputStream in = new FileInputStream("app.properties")) {
            props.load(in);
        }
        String data = props.getProperty("tool");
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void withDefault(InputStream in) throws IOException {
        Properties props = new Properties();
        props.load(in);
        Runtime.getRuntime().exec("sh -c " + props.getProperty("tool", "uptime")); // VULN CWE-78
    }

    public void reassigned() throws IOException {
        Properties props = new Properties();
        props.load(new FileInputStream("app.properties"));
        String data = props.getProperty("tool");
        data = "uptime";
        Runtime.getRuntime().exec(data); // SAFE
    }

    public void notLoaded() throws IOException {
        Properties props = new Properties();
        props.setProperty("tool", "uptime");
        Runtime.getRuntime().exec(props.getProperty("tool")); // SAFE
    }

    public void given(Properties props) throws IOException {
        Runtime.getRuntime().exec(props.getProperty("tool")); // SAFE
    }

    public void system() throws IOException {
        Runtime.getRuntime().exec(System.getProperty("tool")); // VULN CWE-78
    }
}

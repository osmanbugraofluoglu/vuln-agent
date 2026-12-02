import java.io.IOException;
import java.util.Arrays;
import java.util.StringTokenizer;
import javax.servlet.http.HttpServletRequest;

/*
 * Sorgu metninin elle ayrıştırılması: StringTokenizer / split / substring kirliliği taşır.
 */
public class QueryTextCases {

    public void tokenizer(HttpServletRequest request) throws IOException {
        String data = "";
        StringTokenizer parts = new StringTokenizer(request.getQueryString(), "&");
        while (parts.hasMoreTokens()) {
            String part = parts.nextToken();
            if (part.startsWith("id=")) {
                data = part.substring(3);
                break;
            }
        }
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void tokenizerElement(HttpServletRequest request) throws IOException {
        StringTokenizer parts = new StringTokenizer(request.getQueryString());
        Runtime.getRuntime().exec((String) parts.nextElement()); // VULN CWE-78
    }

    public void tokenizerDelim(HttpServletRequest request) throws IOException {
        StringTokenizer parts = new StringTokenizer(request.getQueryString());
        Runtime.getRuntime().exec(parts.nextToken("&")); // VULN CWE-78
    }

    public void splitIndex(HttpServletRequest request) throws IOException {
        String data = request.getQueryString().split("&")[0];
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void splitArray(HttpServletRequest request) throws IOException {
        String[] parts = request.getQueryString().split("&");
        String data = parts[1].substring(3);
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void splitEach(HttpServletRequest request) throws IOException {
        String data = null;
        for (String part : request.getQueryString().split("&")) {
            if (part.startsWith("id=")) {
                data = part.substring(3);
            }
        }
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void splitList(HttpServletRequest request) throws IOException {
        for (String part : Arrays.asList(request.getQueryString().split("&"))) {
            Runtime.getRuntime().exec(part); // VULN CWE-78
        }
    }

    public void subSequence(HttpServletRequest request) throws IOException {
        String data = request.getQueryString().subSequence(3, 8).toString();
        Runtime.getRuntime().exec(data); // VULN CWE-78
    }

    public void fixedText() throws IOException {
        StringTokenizer parts = new StringTokenizer("uptime df", " ");
        Runtime.getRuntime().exec(parts.nextToken()); // SAFE
    }

    public void counted(HttpServletRequest request) throws IOException {
        StringTokenizer parts = new StringTokenizer(request.getQueryString(), "&");
        int n = parts.countTokens();
        Runtime.getRuntime().exec("sleep " + n); // SAFE
    }

    public void number(HttpServletRequest request) throws IOException {
        StringTokenizer parts = new StringTokenizer(request.getQueryString(), "&");
        int n = Integer.parseInt(parts.nextToken().substring(3));
        Runtime.getRuntime().exec("sleep " + n); // SAFE
    }

    public void replaced(HttpServletRequest request) throws IOException {
        String data = request.getQueryString().split("&")[0];
        data = "uptime";
        Runtime.getRuntime().exec(data); // SAFE
    }
}

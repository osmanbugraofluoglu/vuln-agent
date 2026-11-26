import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.client.RestTemplate;

/*
 * Sunucu taraflı istek sahteciliği (SSRF, CWE-918) örnekleri: sunucu, adresini kullanıcının
 * verdiği bir yere istek atıyor. Etiket, adresin istek API'sine verildiği satırdadır
 * (openConnection / openStream, HttpRequest.newBuilder, RestTemplate). SAFE ikizler hostu izin
 * listesiyle / sabit hostla karşılaştırıyor ya da adres sabit.
 */
public class SsrfCases {

    private static final Set<String> ALLOWED_HOSTS = Set.of("api.partner.example", "cdn.example");
    private final HttpClient client = HttpClient.newHttpClient();
    private final RestTemplate restTemplate = new RestTemplate();

    public InputStream fetchPreview(HttpServletRequest request) throws Exception {
        URL url = new URL(request.getParameter("url"));
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(); // VULN CWE-918
        return conn.getInputStream();
    }

    public InputStream fetchPreviewSafe(HttpServletRequest request) throws Exception {
        URL url = new URL(request.getParameter("url"));
        if (!ALLOWED_HOSTS.contains(url.getHost())) {
            throw new SecurityException("host not allowed");
        }
        HttpURLConnection conn = (HttpURLConnection) url.openConnection(); // SAFE
        return conn.getInputStream();
    }

    @GetMapping("/avatar")
    public String fetchAvatar(@RequestParam String avatarUrl) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(avatarUrl)).build(); // VULN CWE-918
        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }

    @GetMapping("/avatar-safe")
    public String fetchAvatarSafe(@RequestParam String avatarUrl) throws Exception {
        URI uri = URI.create(avatarUrl);
        if (!"cdn.example".equals(uri.getHost())) {
            throw new SecurityException("host not allowed");
        }
        HttpRequest req = HttpRequest.newBuilder(uri).build(); // SAFE
        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }

    public InputStream readFeed(HttpServletRequest request) throws Exception {
        return new URL(request.getParameter("feed")).openStream(); // VULN CWE-918
    }

    public InputStream readStatusFeed() throws Exception {
        return new URL("https://status.example/feed.xml").openStream(); // SAFE
    }

    @GetMapping("/proxy")
    public String proxy(@RequestParam String target) {
        return restTemplate.getForObject(target, String.class); // VULN CWE-918
    }

    @GetMapping("/proxy-safe")
    public String proxySafe(@RequestParam String target) {
        if (!target.matches("https://api\.partner\.example/[a-z0-9/]*")) {
            throw new SecurityException("target not allowed");
        }
        return restTemplate.getForObject(target, String.class); // SAFE
    }
}

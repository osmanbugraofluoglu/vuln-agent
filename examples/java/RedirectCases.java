import java.io.IOException;
import java.net.URI;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

/*
 * Açık yönlendirme (CWE-601) örnekleri: kullanıcı, adresini kendi verdiği bir yere
 * yönlendiriliyor (oltalama). Etiket, adresin yönlendirme API'sine verildiği satırdadır
 * (sendRedirect, "redirect:" dönüşü, new RedirectView). SAFE ikizler izin listesi / host
 * kontrolü kullanıyor ya da adres sabit bir yerel yolla başlıyor.
 */
@Controller
public class RedirectCases {

    private static final Set<String> ALLOWED_PAGES = Set.of("/home", "/orders", "/profile");

    public void afterLogin(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("next")); // VULN CWE-601
    }

    public void afterLoginSafe(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String requested = request.getParameter("next");
        String next = ALLOWED_PAGES.contains(requested) ? requested : "/home";
        response.sendRedirect(next); // SAFE
    }

    @GetMapping("/go")
    public String go(@RequestParam String url) {
        return "redirect:" + url; // VULN CWE-601
    }

    // Sabit yerel yol: host değişemez
    @GetMapping("/order")
    public String showOrder(@RequestParam String orderId) {
        return "redirect:/orders/" + orderId; // SAFE
    }

    @GetMapping("/external")
    public RedirectView external(@RequestParam String target) {
        return new RedirectView(target); // VULN CWE-601
    }

    @GetMapping("/external-safe")
    public RedirectView externalSafe(@RequestParam String target) {
        URI uri = URI.create(target);
        if (!"docs.example".equals(uri.getHost())) {
            return new RedirectView("/");
        }
        return new RedirectView(uri.toString()); // SAFE
    }
}

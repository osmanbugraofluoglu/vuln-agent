import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.SQLException;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/bench")
public class BenchController {

    private final BenchService service;

    public BenchController(BenchService service) {
        this.service = service;
    }

    // SQLi chain (concat): Controller -> Service -> Repository.
    @GetMapping("/users/concat")
    public List<String> usersConcat(@RequestParam("name") String name) throws SQLException {
        return service.searchByNameConcat(name);
    }

    // SQLi chain (String.format), input via request.getParameter.
    @GetMapping("/users/format")
    public List<String> usersFormat(HttpServletRequest request) throws SQLException {
        String name = request.getParameter("name");
        return service.searchByNameFormat(name);
    }

    // SQLi chain (StringBuilder).
    @GetMapping("/users/builder")
    public List<String> usersBuilder(@RequestParam("name") String name) throws SQLException {
        return service.searchByNameBuilder(name);
    }

    // SQLi chain with insufficient quote stripping.
    @GetMapping("/users/stripped")
    public List<String> usersStripped(HttpServletRequest request) throws SQLException {
        return service.searchByNameStripped(request.getParameter("name"));
    }

    // Safe twin of the name search chains (PreparedStatement).
    @GetMapping("/users/prepared")
    public List<String> usersPrepared(@RequestParam("name") String name) throws SQLException {
        return service.searchByNameSafe(name);
    }

    // Safe chain: parseInt in the service.
    @GetMapping("/users/by-id")
    public List<String> usersById(@RequestParam("id") String id) throws SQLException {
        return service.searchById(id);
    }

    // Unsafe ORDER BY chain.
    @GetMapping("/users/sorted")
    public List<String> usersSorted(HttpServletRequest request) throws SQLException {
        return service.listSortedUnsafe(request.getParameter("sort"));
    }

    // Safe ORDER BY chain (whitelist).
    @GetMapping("/users/sorted-safe")
    public List<String> usersSortedSafe(@RequestParam("sort") String sort) throws SQLException {
        return service.listSortedSafe(sort);
    }

    // PreparedStatement with a concatenated LIKE term.
    @GetMapping("/users/like")
    public List<String> usersLike(@RequestParam("q") String q) throws SQLException {
        return service.searchLikeBroken(q);
    }

    // Safe LIKE twin.
    @GetMapping("/users/like-safe")
    public List<String> usersLikeSafe(@RequestParam("q") String q) throws SQLException {
        return service.searchLikeSafe(q);
    }

    // Deep chain: the service builds a WHERE fragment and the repository executes it.
    @GetMapping("/users/by-role")
    public List<String> usersByRole(HttpServletRequest request) throws SQLException {
        return service.searchByRole(request.getParameter("role"));
    }

    // Safe deep chain: the role selects a constant fragment.
    @GetMapping("/users/by-role-safe")
    public List<String> usersByRoleSafe(@RequestParam("role") String role) throws SQLException {
        return service.searchByRoleSafe(role);
    }

    // Constants only.
    @GetMapping("/users/all")
    public List<String> usersAll() throws SQLException {
        return service.listAll();
    }

    // Command injection chain via Runtime.exec.
    @GetMapping("/ping/concat")
    public String pingConcat(@RequestParam("host") String host) throws IOException {
        return service.pingConcat(host);
    }

    // Command injection chain via sh -c.
    @GetMapping("/ping/shell")
    public String pingShell(HttpServletRequest request) throws IOException {
        return service.pingShell(request.getParameter("host"));
    }

    // Command injection chain with insufficient stripping.
    @GetMapping("/ping/stripped")
    public String pingStripped(@RequestParam("host") String host) throws IOException {
        return service.pingStripped(host);
    }

    // Safe twin: whitelist plus argv array.
    @GetMapping("/ping/validated")
    public String pingValidated(@RequestParam("host") String host) throws IOException {
        return service.pingValidated(host);
    }

    // Safe twin: numeric argument only.
    @GetMapping("/ping/count")
    public String pingCount(HttpServletRequest request) throws IOException {
        return service.pingCount(request.getParameter("count"));
    }

    // Path traversal chain (concat).
    @GetMapping("/files/concat")
    public String filesConcat(@RequestParam("name") String name) throws IOException {
        return service.readConcat(name);
    }

    // Path traversal chain (FileInputStream).
    @GetMapping("/files/stream")
    public String filesStream(HttpServletRequest request) throws IOException {
        return service.readViaStream(request.getParameter("name"));
    }

    // Path traversal chain with insufficient ../ stripping.
    @GetMapping("/files/stripped")
    public String filesStripped(@RequestParam("name") String name) throws IOException {
        return service.readStripped(name);
    }

    // Safe twin: resolve, normalize and prefix check.
    @GetMapping("/files/resolved")
    public String filesResolved(@RequestParam("name") String name) throws IOException {
        return service.readResolved(name);
    }

    // Safe twin: file name only.
    @GetMapping("/files/name-only")
    public String filesNameOnly(HttpServletRequest request) throws IOException {
        return service.readNameOnly(request.getParameter("name"));
    }

    // Safe twin: lookup key.
    @GetMapping("/files/by-key")
    public String filesByKey(@RequestParam("key") String key) throws IOException {
        return service.readByKey(key);
    }

    // Reflected XSS chain.
    @GetMapping("/greet/raw")
    public void greetRaw(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        service.greetRaw(request.getParameter("name"), response.getWriter());
    }

    // Reflected XSS chain with insufficient <script> stripping.
    @GetMapping("/greet/stripped")
    public void greetStripped(@RequestParam("name") String name, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        service.greetStripped(name, response.getWriter());
    }

    // Safe twin: HTML-escaped output.
    @GetMapping("/greet/escaped")
    public void greetEscaped(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        service.greetEscaped(request.getParameter("name"), response.getWriter());
    }

    // Safe twin: numeric value only.
    @GetMapping("/greet/visitor")
    public void visitor(@RequestParam("n") String n, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        service.visitor(n, response.getWriter());
    }
}

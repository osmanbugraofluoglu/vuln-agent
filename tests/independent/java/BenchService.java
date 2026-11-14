import java.io.IOException;
import java.io.PrintWriter;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

public class BenchService {

    private static final Map<String, String> ROLE_FILTERS = Map.of(
        "admin", "role = 'admin'",
        "user", "role = 'user'");

    private final BenchRepository repository;
    private final SystemExecutor executor;
    private final FileStore fileStore;
    private final HtmlRenderer renderer;

    public BenchService(BenchRepository repository, SystemExecutor executor, FileStore fileStore, HtmlRenderer renderer) {
        this.repository = repository;
        this.executor = executor;
        this.fileStore = fileStore;
        this.renderer = renderer;
    }

    // Trims and lower-cases a value. Dangerous characters are NOT removed.
    private String normalize(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase();
    }

    // Second hop in the chain, delegates to normalize.
    private String prepareTerm(String raw) {
        return normalize(raw);
    }

    // Builds a WHERE fragment by concatenating the role text.
    private String buildRoleFilter(String role) {
        return "role = '" + role + "'";
    }

    // Chain: Controller -> searchByNameConcat -> prepareTerm -> normalize -> Repository.findByNameConcat.
    public List<String> searchByNameConcat(String name) throws SQLException {
        return repository.findByNameConcat(prepareTerm(name));
    }

    public List<String> searchByNameFormat(String name) throws SQLException {
        return repository.findByNameFormat(prepareTerm(name));
    }

    public List<String> searchByNameBuilder(String name) throws SQLException {
        return repository.findByNameBuilder(normalize(name));
    }

    public List<String> searchByNameStripped(String name) throws SQLException {
        return repository.findByNameStripped(normalize(name));
    }

    public List<String> searchByNameSafe(String name) throws SQLException {
        return repository.findByNamePrepared(prepareTerm(name));
    }

    // Safe chain: the text is parsed into an int before reaching the repository.
    public List<String> searchById(String idText) throws SQLException {
        int id = Integer.parseInt(idText.trim());
        return repository.findByIdNumeric(id);
    }

    public List<String> listSortedUnsafe(String sort) throws SQLException {
        return repository.findAllOrderedUnsafe(normalize(sort));
    }

    public List<String> listSortedSafe(String sort) throws SQLException {
        return repository.findAllOrderedWhitelist(normalize(sort));
    }

    public List<String> searchLikeBroken(String term) throws SQLException {
        return repository.searchLikeBroken(prepareTerm(term));
    }

    public List<String> searchLikeSafe(String term) throws SQLException {
        return repository.searchLikePrepared(prepareTerm(term));
    }

    // Chain: Controller -> searchByRole -> buildRoleFilter -> Repository.findByWhereClause.
    public List<String> searchByRole(String role) throws SQLException {
        return repository.findByWhereClause(buildRoleFilter(normalize(role)));
    }

    // Safe chain: the role only selects a constant fragment from a whitelist map.
    public List<String> searchByRoleSafe(String role) throws SQLException {
        return repository.findByFixedFilter(ROLE_FILTERS.getOrDefault(normalize(role), "role = 'user'"));
    }

    public List<String> listAll() throws SQLException {
        return repository.findAllConstant();
    }

    public String pingConcat(String host) throws IOException {
        return executor.pingConcat(normalize(host));
    }

    public String pingShell(String host) throws IOException {
        return executor.pingShell(prepareTerm(host));
    }

    public String pingStripped(String host) throws IOException {
        return executor.pingStripped(normalize(host));
    }

    public String pingValidated(String host) throws IOException {
        return executor.pingValidated(normalize(host));
    }

    public String pingCount(String countText) throws IOException {
        return executor.pingCount(Integer.parseInt(countText.trim()));
    }

    public String readConcat(String name) throws IOException {
        return fileStore.readConcat(prepareTerm(name));
    }

    public String readViaStream(String name) throws IOException {
        return fileStore.readViaStream(normalize(name));
    }

    public String readStripped(String name) throws IOException {
        return fileStore.readStripped(normalize(name));
    }

    public String readResolved(String name) throws IOException {
        return fileStore.readResolved(prepareTerm(name));
    }

    public String readNameOnly(String name) throws IOException {
        return fileStore.readNameOnly(normalize(name));
    }

    public String readByKey(String key) throws IOException {
        return fileStore.readByKey(normalize(key));
    }

    public void greetRaw(String name, PrintWriter out) {
        renderer.renderRaw(out, prepareTerm(name));
    }

    public void greetStripped(String name, PrintWriter out) {
        renderer.renderStripped(out, normalize(name));
    }

    public void greetEscaped(String name, PrintWriter out) {
        renderer.renderEscaped(out, prepareTerm(name));
    }

    public void visitor(String numberText, PrintWriter out) {
        renderer.renderNumber(out, Integer.parseInt(numberText.trim()));
    }
}

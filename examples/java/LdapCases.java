import java.util.List;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.support.LdapEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/*
 * LDAP enjeksiyonu (CWE-90) örnekleri: dışarıdan gelen değer LDAP arama filtresine kodlanmadan
 * ekleniyor. Etiket, filtrenin arama API'sine verildiği satırdadır (DirContext.search,
 * LdapTemplate.search). SAFE ikizler değeri kodluyor (LdapEncoder.filterEncode), {0} yer
 * tutucusu kullanıyor ya da regex ile doğruluyor.
 */
public class LdapCases {

    private DirContext ctx;
    private LdapTemplate ldapTemplate;

    public NamingEnumeration<SearchResult> findUser(HttpServletRequest request) throws NamingException {
        String filter = "(uid=" + request.getParameter("user") + ")";
        return ctx.search("ou=people,dc=example,dc=com", filter, new SearchControls()); // VULN CWE-90
    }

    public NamingEnumeration<SearchResult> findUserEncoded(HttpServletRequest request) throws NamingException {
        String filter = "(uid=" + LdapEncoder.filterEncode(request.getParameter("user")) + ")";
        return ctx.search("ou=people,dc=example,dc=com", filter, new SearchControls()); // SAFE
    }

    // Parametreli filtre: değer {0} yerine ayrı argüman olarak veriliyor
    public NamingEnumeration<SearchResult> findUserParameterized(HttpServletRequest request) throws NamingException {
        Object[] values = {request.getParameter("user")};
        return ctx.search("ou=people,dc=example,dc=com", "(uid={0})", values, new SearchControls()); // SAFE
    }

    @GetMapping("/people")
    public List<String> searchPeople(@RequestParam String name) {
        return ldapTemplate.search("ou=people", "(cn=" + name + "*)", // VULN CWE-90
                (AttributesMapper<String>) attrs -> (String) attrs.get("cn").get());
    }

    @GetMapping("/people-safe")
    public List<String> searchPeopleSafe(@RequestParam String name) {
        if (!name.matches("[A-Za-z ]{1,40}")) {
            throw new IllegalArgumentException("invalid name");
        }
        return ldapTemplate.search("ou=people", "(cn=" + name + "*)", // SAFE
                (AttributesMapper<String>) attrs -> (String) attrs.get("cn").get());
    }
}

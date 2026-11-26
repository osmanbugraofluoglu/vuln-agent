import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpression;
import javax.xml.xpath.XPathFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.w3c.dom.Document;

/*
 * XPath enjeksiyonu (CWE-643) örnekleri: dışarıdan gelen değer XPath ifadesine ekleniyor.
 * Etiket, ifadenin XPath API'sine verildiği satırdadır (XPath.evaluate / compile). SAFE
 * ikizler değişken çözücülü ($name) sabit ifade kullanıyor ya da değeri regex ile doğruluyor.
 */
public class XPathCases {

    private Document users;
    private final XPath xpath = XPathFactory.newInstance().newXPath();

    public String findRole(HttpServletRequest request) throws Exception {
        String expr = "//user[name='" + request.getParameter("name") + "']/role/text()";
        return xpath.evaluate(expr, users); // VULN CWE-643
    }

    // Parametreli XPath: değer ifadeye eklenmiyor, $name değişkeni olarak çözülüyor
    public String findRoleParameterized(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        XPath local = XPathFactory.newInstance().newXPath();
        local.setXPathVariableResolver(variable -> name);
        return local.evaluate("//user[name=$name]/role/text()", users); // SAFE
    }

    @GetMapping("/price")
    public String price(@RequestParam String sku) throws Exception {
        XPathExpression compiled = xpath.compile("/catalog/item[@sku='" + sku + "']/price"); // VULN CWE-643
        return compiled.evaluate(users);
    }

    @GetMapping("/price-safe")
    public String priceSafe(@RequestParam String sku) throws Exception {
        if (!sku.matches("[A-Z0-9-]{1,20}")) {
            throw new IllegalArgumentException("invalid sku");
        }
        XPathExpression compiled = xpath.compile("/catalog/item[@sku='" + sku + "']/price"); // SAFE
        return compiled.evaluate(users);
    }
}

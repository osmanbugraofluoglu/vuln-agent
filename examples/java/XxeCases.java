import java.io.StringReader;
import javax.servlet.http.HttpServletRequest;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/*
 * XML dış varlık (XXE, CWE-611) örnekleri: dışarıdan gelen XML, DTD / dış varlıklar
 * kapatılmamış bir ayrıştırıcıyla okunuyor. Etiket, ayrıştırma (parse) satırındadır. SAFE
 * ikizler aynı metotta DTD'yi / dış varlıkları kapatıyor ya da sunucunun kendi dosyasını
 * okuyor.
 */
public class XxeCases {

    public Document parseOrder(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = dbf.newDocumentBuilder();
        return builder.parse(request.getInputStream()); // VULN CWE-611
    }

    public Document parseOrderSafe(HttpServletRequest request) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = dbf.newDocumentBuilder();
        return builder.parse(request.getInputStream()); // SAFE
    }

    @PostMapping("/invoice")
    public Document parseInvoice(@RequestBody String xml) throws Exception {
        DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(xml))); // VULN CWE-611
    }

    @PostMapping("/invoice-safe")
    public Document parseInvoiceSafe(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml))); // SAFE
    }

    // Sunucunun kendi dosyası: dışarıdan gelen XML yok
    public Document parseBundledConfig() throws Exception {
        DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        return builder.parse(getClass().getResourceAsStream("/config.xml")); // SAFE
    }

    public void scanFeed(HttpServletRequest request, DefaultHandler handler) throws Exception {
        SAXParser parser = SAXParserFactory.newInstance().newSAXParser();
        parser.parse(request.getInputStream(), handler); // VULN CWE-611
    }

    public void scanFeedSafe(HttpServletRequest request, DefaultHandler handler) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        SAXParser parser = spf.newSAXParser();
        parser.parse(request.getInputStream(), handler); // SAFE
    }

    public XMLStreamReader streamItems(HttpServletRequest request) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        return xif.createXMLStreamReader(request.getInputStream()); // VULN CWE-611
    }

    public XMLStreamReader streamItemsSafe(HttpServletRequest request) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        return xif.createXMLStreamReader(request.getInputStream()); // SAFE
    }
}

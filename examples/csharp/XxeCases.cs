using System.IO;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

/*
 * XML dış varlık (XXE, CWE-611) örnekleri: dışarıdan gelen XML, dış varlıkları çözen
 * (XmlResolver) ya da DTD işleyen bir ayrıştırıcıyla okunuyor. Etiket, ayrıştırma (Load /
 * LoadXml / XmlReader.Create / new XmlTextReader) satırındadır. SAFE ikizler XmlResolver =
 * null ya da DtdProcessing.Prohibit kullanıyor.
 */
public class XxeCases : ControllerBase
{
    [HttpPost("order")]
    public string ParseOrder([FromBody] string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml); // VULN CWE-611
        return doc.InnerText;
    }

    [HttpPost("order-safe")]
    public string ParseOrderSafe([FromBody] string xml)
    {
        var doc = new XmlDocument { XmlResolver = null };
        doc.LoadXml(xml); // SAFE
        return doc.InnerText;
    }

    // .NET Framework'te (4.5.2 öncesi) XmlDocument'in varsayılan çözücüsü XmlUrlResolver
    [HttpPost("legacy-order")]
    public string ParseLegacyOrder()
    {
        var doc = new XmlDocument();
        doc.Load(Request.Body); // VULN CWE-611
        return doc.InnerText;
    }

    [HttpPost("feed")]
    public string ReadFeed()
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        using var reader = XmlReader.Create(Request.Body, settings); // VULN CWE-611
        reader.MoveToContent();
        return reader.ReadOuterXml();
    }

    [HttpPost("feed-safe")]
    public string ReadFeedSafe()
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        using var reader = XmlReader.Create(Request.Body, settings); // SAFE
        reader.MoveToContent();
        return reader.ReadOuterXml();
    }

    [HttpPost("legacy-feed")]
    public string ReadLegacyFeed()
    {
        var reader = new XmlTextReader(Request.Body); // VULN CWE-611
        reader.MoveToContent();
        return reader.ReadOuterXml();
    }

    [HttpPost("legacy-feed-safe")]
    public string ReadLegacyFeedSafe()
    {
        var reader = new XmlTextReader(Request.Body) { DtdProcessing = DtdProcessing.Prohibit }; // SAFE
        reader.MoveToContent();
        return reader.ReadOuterXml();
    }

    public string ReadBundledConfig()
    {
        var doc = new XmlDocument();
        doc.Load("config.xml"); // SAFE
        return doc.InnerText;
    }
}

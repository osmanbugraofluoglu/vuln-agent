using System;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using System.Xml.XPath;
using Microsoft.AspNetCore.Mvc;

/*
 * XPath enjeksiyonu (CWE-643) örnekleri: dışarıdan gelen değer XPath ifadesine ekleniyor.
 * Etiket, ifadenin XPath API'sine verildiği satırdadır (SelectSingleNode / SelectNodes,
 * XPathNavigator.Evaluate, XPathSelectElement). SAFE ikizler değeri regex ile doğruluyor ya da
 * ifade sabit.
 */
public class XPathCases : ControllerBase
{
    private readonly XmlDocument _users = new XmlDocument();

    [HttpGet("role")]
    public string FindRole([FromQuery] string name)
    {
        var node = _users.SelectSingleNode("//user[name='" + name + "']/role"); // VULN CWE-643
        return node?.InnerText;
    }

    [HttpGet("role-safe")]
    public string FindRoleSafe([FromQuery] string name)
    {
        if (!Regex.IsMatch(name, "^[A-Za-z]{1,32}$"))
        {
            return null;
        }
        var node = _users.SelectSingleNode("//user[name='" + name + "']/role"); // SAFE
        return node?.InnerText;
    }

    [HttpGet("orders")]
    public double CountOrders([FromQuery] string customer)
    {
        XPathNavigator nav = _users.CreateNavigator();
        var expr = $"count(//order[customer='{customer}'])";
        return Convert.ToDouble(nav.Evaluate(expr)); // VULN CWE-643
    }

    [HttpGet("items")]
    public int CountItems()
    {
        return _users.SelectNodes("//item").Count; // SAFE
    }

    [HttpGet("product")]
    public string Product()
    {
        var catalog = XDocument.Load("catalog.xml");
        var element = catalog.XPathSelectElement("//product[@id='" + Request.Query["id"] + "']"); // VULN CWE-643
        return element?.Value;
    }
}

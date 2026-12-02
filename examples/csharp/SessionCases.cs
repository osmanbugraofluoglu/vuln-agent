using System.Collections.Generic;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

/*
 * Güven sınırı (CWE-501, C#): kullanıcı girdisi denetlenmeden oturuma yazılıyor.
 */
public class SessionCases : Controller
{
    private static readonly HashSet<string> Themes = new HashSet<string> { "dark", "light" };

    [HttpGet("s-value")]
    public void Value([FromQuery] string theme)
    {
        HttpContext.Session.SetString("theme", theme); // VULN CWE-501
    }

    [HttpGet("s-key")]
    public void Key([FromQuery] string name)
    {
        HttpContext.Session.SetInt32(name, 1); // VULN CWE-501
    }

    [HttpGet("s-index")]
    public void Indexer()
    {
        Session["theme"] = Request.Query["t"].ToString(); // VULN CWE-501
    }

    [HttpGet("s-index-key")]
    public void IndexerKey([FromQuery] string name)
    {
        Session[name] = "dark"; // VULN CWE-501
    }

    [HttpGet("s-joined")]
    public void Joined([FromQuery] string theme)
    {
        ISession session = HttpContext.Session;
        session.SetString("theme", "t-" + theme); // VULN CWE-501
    }

    [HttpGet("s-const")]
    public void Constant()
    {
        HttpContext.Session.SetString("theme", "dark"); // SAFE
    }

    [HttpGet("s-number")]
    public void Number([FromQuery] string size)
    {
        HttpContext.Session.SetInt32("size", int.Parse(size)); // SAFE
    }

    [HttpGet("s-try")]
    public void TryNumber([FromQuery] string size)
    {
        if (int.TryParse(size, out var n))
        {
            Session["size"] = n; // SAFE
        }
    }

    [HttpGet("s-allowed")]
    public void Allowed([FromQuery] string theme)
    {
        if (!Themes.Contains(theme))
        {
            return;
        }
        HttpContext.Session.SetString("theme", theme); // SAFE
    }

    [HttpGet("s-regex")]
    public void Matched([FromQuery] string theme)
    {
        if (Regex.IsMatch(theme, "^[a-z]{1,10}$"))
        {
            HttpContext.Session.SetString("theme", theme); // SAFE
        }
    }

    [HttpGet("s-match")]
    public void MatchSuccess([FromQuery] string theme)
    {
        if (!Regex.Match(theme, "^[a-z]{1,10}$").Success)
        {
            return;
        }
        HttpContext.Session.SetString("theme", theme); // SAFE
    }

    private void ParameterOnly(ISession session, string label)
    {
        session.SetString("label", "l-" + label); // SAFE
    }
}

using System;
using System.Diagnostics;
using System.Linq;
using System.Web;

/*
 * Sorgu metninin elle ayrıştırılması (C#): Url.Query / QueryString.ToString() + Split / Substring.
 */
public class QueryTextCases
{
    public void UrlQuery(HttpRequest rq)
    {
        string data = "";
        foreach (string part in rq.Url.Query.Split('&'))
        {
            if (part.StartsWith("id="))
            {
                data = part.Substring(3);
            }
        }
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void QueryString(HttpRequest rq)
    {
        string[] parts = rq.QueryString.ToString().Split('&');
        string data = parts[0].Substring(3);
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void VarEach()
    {
        foreach (var part in HttpContext.Current.Request.Url.Query.TrimStart('?').Split('&'))
        {
            Process.Start("/bin/sh", "-c " + part); // VULN CWE-78
        }
    }

    public void Index(HttpRequest rq)
    {
        string data = rq.RawUrl.Split('?')[1];
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void Selected(HttpRequest rq)
    {
        string data = rq.Url.Query.Split('&').FirstOrDefault();
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void Parsed(HttpRequest rq)
    {
        var all = HttpUtility.ParseQueryString(rq.Url.Query);
        Process.Start("/bin/sh", "-c " + all["id"]); // VULN CWE-78
    }

    public void ParsedGet(HttpRequest rq)
    {
        string data = HttpUtility.ParseQueryString(rq.Url.Query).Get("id");
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void Fixed()
    {
        string data = "uptime df".Split(' ')[0];
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }

    public void Counted(HttpRequest rq)
    {
        int n = rq.Url.Query.Split('&').Length;
        Process.Start("/bin/sh", "-c sleep " + n); // SAFE
    }

    public void Number(HttpRequest rq)
    {
        int n = int.Parse(rq.Url.Query.Split('&')[0].Substring(3));
        Process.Start("/bin/sh", "-c sleep " + n); // SAFE
    }
}

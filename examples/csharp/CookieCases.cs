using System.Web;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

/*
 * Secure işareti olmayan çerez (CWE-614, C#). Etiket nesnenin oluşturulduğu satırda.
 */
public class CookieCases : Controller
{
    private readonly bool _https;

    public void Missing()
    {
        var options = new CookieOptions { HttpOnly = true }; // VULN CWE-614
        Response.Cookies.Append("theme", "dark", options);
    }

    public void Disabled()
    {
        var options = new CookieOptions(); // VULN CWE-614
        options.Secure = false;
        Response.Cookies.Append("theme", "dark", options);
    }

    public void Inline()
    {
        Response.Cookies.Append("theme", "dark", new CookieOptions { Secure = false }); // VULN CWE-614
    }

    public void Implicit()
    {
        CookieOptions options = new() { HttpOnly = true }; // VULN CWE-614
        HttpContext.Response.Cookies.Append("theme", "dark", options);
    }

    public void Classic()
    {
        var c = new HttpCookie("theme", "dark"); // VULN CWE-614
        c.HttpOnly = true;
        Response.Cookies.Add(c);
    }

    public void Enabled()
    {
        var options = new CookieOptions { HttpOnly = true, Secure = true }; // SAFE
        Response.Cookies.Append("theme", "dark", options);
    }

    public void EnabledLater()
    {
        var options = new CookieOptions(); // SAFE
        options.Secure = true;
        Response.Cookies.Append("theme", "dark", options);
    }

    public void InlineEnabled()
    {
        Response.Cookies.Append("theme", "dark", new() { Secure = true }); // SAFE
    }

    public void Dynamic()
    {
        var options = new CookieOptions { Secure = _https }; // SAFE
        Response.Cookies.Append("theme", "dark", options);
    }

    public void Helper()
    {
        var c = new HttpCookie("theme", "dark"); // SAFE
        Harden(c);
        Response.Cookies.Add(c);
    }

    private void Harden(HttpCookie c)
    {
        c.Secure = true;
    }

    public void ClassicEnabled()
    {
        var c = new HttpCookie("theme", "dark") { Secure = true }; // SAFE
        Response.SetCookie(c);
    }

    public CookieOptions NotUsed()
    {
        return new CookieOptions(); // SAFE
    }
}

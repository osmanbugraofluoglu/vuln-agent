using System;
using Microsoft.AspNetCore.Mvc;

/*
 * Açık yönlendirme (CWE-601) örnekleri: kullanıcı, adresini kendi verdiği bir yere
 * yönlendiriliyor (oltalama). Etiket, adresin yönlendirme API'sine verildiği satırdadır
 * (Redirect, Response.Redirect, new RedirectResult). SAFE ikizler Url.IsLocalUrl / host
 * kontrolü / LocalRedirect kullanıyor ya da adres sabit bir yerel yolla başlıyor.
 */
public class RedirectCases : Controller
{
    [HttpGet("login-done")]
    public IActionResult AfterLogin([FromQuery] string returnUrl)
    {
        return Redirect(returnUrl); // VULN CWE-601
    }

    [HttpGet("login-done-safe")]
    public IActionResult AfterLoginSafe([FromQuery] string returnUrl)
    {
        if (!Url.IsLocalUrl(returnUrl))
        {
            return Redirect("/");
        }
        return Redirect(returnUrl); // SAFE
    }

    [HttpGet("login-done-local")]
    public IActionResult AfterLoginLocal([FromQuery] string returnUrl)
    {
        return LocalRedirect(returnUrl); // SAFE
    }

    [HttpGet("legacy")]
    public void Legacy()
    {
        Response.Redirect(Request.Query["next"]); // VULN CWE-601
    }

    // Sabit yerel yol: host değişemez
    [HttpGet("docs")]
    public IActionResult Docs([FromQuery] string page)
    {
        return Redirect("/docs/" + page); // SAFE
    }

    [HttpGet("partner")]
    public IActionResult Partner([FromQuery] string target)
    {
        return new RedirectResult(target); // VULN CWE-601
    }

    [HttpGet("partner-safe")]
    public IActionResult PartnerSafe([FromQuery] string target)
    {
        var uri = new Uri(target);
        if (uri.Host != "partner.example")
        {
            return BadRequest();
        }
        return new RedirectResult(uri.ToString()); // SAFE
    }
}

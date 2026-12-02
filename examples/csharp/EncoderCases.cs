using System.Data.SqlClient;
using System.Net;
using System.Web;
using System.Web.Security.AntiXss;
using Microsoft.AspNetCore.Mvc;

/*
 * Kodlayıcılar sadece kendi bağlamını temizler (C#): HtmlEncode / AntiXssEncoder XSS'i temizler,
 * SQL'i temizlemez.
 */
public class EncoderCases : ControllerBase
{
    [HttpGet("enc-http")]
    public IActionResult EncHttp([FromQuery] string p)
    {
        var bar = HttpUtility.HtmlEncode(p);
        return Content("<p>" + bar + "</p>", "text/html"); // SAFE
    }

    [HttpGet("enc-http-sql")]
    public void EncHttpInSql([FromQuery] string p)
    {
        var bar = HttpUtility.HtmlEncode(p);
        using var cmd = new SqlCommand("SELECT * FROM t WHERE id = " + bar); // VULN CWE-89
    }

    [HttpGet("enc-web")]
    public IActionResult EncWeb([FromQuery] string p)
    {
        return Content("<p>" + WebUtility.HtmlEncode(p) + "</p>", "text/html"); // SAFE
    }

    [HttpGet("enc-antixss")]
    public IActionResult EncAntiXss([FromQuery] string p)
    {
        return Content("<p>" + AntiXssEncoder.HtmlEncode(p, true) + "</p>", "text/html"); // SAFE
    }

    [HttpGet("enc-antixss-sql")]
    public void EncAntiXssInSql([FromQuery] string p)
    {
        using var cmd = new SqlCommand("SELECT * FROM t WHERE id = " + AntiXssEncoder.XmlEncode(p)); // VULN CWE-89
    }
}

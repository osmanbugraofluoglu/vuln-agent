using System;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

/*
 * Güvensiz rastgele (CWE-330, C#), değerin gittiği yere göre: Cookie'ye, oturuma (Session) ya da
 * yanıt başlığına yazılan System.Random değeri bulgu. Etiket, rastgele değerin üretildiği
 * satırdadır. Renk gibi kullanımlar ve RandomNumberGenerator bulgu değil.
 */
public class RandomFlowCases : ControllerBase
{
    private static readonly Random Rng = new Random();

    [HttpGet("remember")]
    public IActionResult Remember()
    {
        var value = Rng.Next(); // VULN CWE-330
        Response.Cookies.Append("remember", value.ToString());
        return Ok();
    }

    [HttpGet("marker")]
    public IActionResult Marker()
    {
        HttpContext.Session.SetString("marker", Rng.NextInt64().ToString()); // VULN CWE-330
        return Ok();
    }

    [HttpGet("check")]
    public IActionResult Check()
    {
        var n = Rng.Next(); // VULN CWE-330
        Response.Headers["X-Request-Check"] = n.ToString();
        return Ok();
    }

    [HttpGet("remember-safe")]
    public IActionResult RememberSafe()
    {
        var bytes = RandomNumberGenerator.GetBytes(16); // SAFE
        Response.Cookies.Append("remember", Convert.ToHexString(bytes));
        return Ok();
    }

    [HttpGet("color")]
    public IActionResult Color()
    {
        var color = Rng.Next(0xFFFFFF); // SAFE
        return Content("#" + color.ToString("x6"));
    }
}

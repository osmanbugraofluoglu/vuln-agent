using System;
using Microsoft.AspNetCore.Mvc;

/*
 * Açık yönlendirmede göreli yol koruması (C#): hedef "/" ile başlıyor ve "//" ile başlamıyorsa
 * adres aynı sitede kalır.
 */
public class RelativeRedirectCases : Controller
{
    [HttpGet("rel-pos")]
    public IActionResult RelPositive([FromQuery] string next)
    {
        if (next.StartsWith("/") && !next.StartsWith("//"))
        {
            return Redirect(next); // SAFE
        }
        return Redirect("/");
    }

    [HttpGet("rel-early")]
    public IActionResult RelEarlyReturn([FromQuery] string next)
    {
        if (!next.StartsWith("/", StringComparison.Ordinal) || next.StartsWith("//", StringComparison.Ordinal))
        {
            return BadRequest();
        }
        return Redirect(next); // SAFE
    }

    [HttpGet("rel-half")]
    public IActionResult HalfGuard([FromQuery] string next)
    {
        if (!next.StartsWith("/"))
        {
            return BadRequest();
        }
        return Redirect(next); // VULN CWE-601
    }

    [HttpGet("rel-else")]
    public IActionResult WrongBranch([FromQuery] string next)
    {
        if (next.StartsWith("/") && !next.StartsWith("//"))
        {
            return Redirect("/");
        }
        return Redirect(next); // VULN CWE-601
    }
}

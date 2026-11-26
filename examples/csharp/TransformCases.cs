using System;
using System.Data.SqlClient;
using System.Text;
using Microsoft.AspNetCore.Mvc;

/*
 * Ara dönüşümler kirliliği korur (C#): Uri.UnescapeDataString, Base64 kodla / çöz
 * (Convert.ToBase64String / FromBase64String + Encoding.UTF8.GetString), Split, ToLowerInvariant.
 * SAFE ikizde dönüşüm girdinin uzunluğunu taşıyor.
 */
public class TransformCases : ControllerBase
{
    [HttpGet("decode")]
    public void Decode([FromQuery] string p)
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Uri.UnescapeDataString(p)));
        var bar = Encoding.UTF8.GetString(Convert.FromBase64String(encoded)).Split(',')[0].ToLowerInvariant();
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("length")]
    public void Length([FromQuery] string p)
    {
        var bar = p.Length.ToString();
        using var cmd = new SqlCommand("SELECT * FROM t WHERE len = " + bar); // SAFE
    }
}

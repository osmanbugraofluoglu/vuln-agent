using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Metotlar arası dönüş değeri (C#): kirli argüman alan bir metot onu ya da ondan türettiği
 * değeri döndürüyorsa çağrının sonucu kirlidir. SAFE ikizlerde çağrılan metot sabit / sayı
 * döndürüyor.
 */
public class ReturnFlowCases : ControllerBase
{
    [HttpGet("account")]
    public void LookupAccount([FromQuery] string account)
    {
        var bar = new Shaper().ShapeAccount(account);
        using var cmd = new SqlCommand("SELECT * FROM accounts WHERE id = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("account-safe")]
    public void LookupAccountSafe([FromQuery] string account)
    {
        var bar = new Shaper().FixedAccount(account);
        using var cmd = new SqlCommand("SELECT * FROM accounts WHERE id = '" + bar + "'"); // SAFE
    }

    [HttpGet("page")]
    public void Page([FromQuery] string p)
    {
        using var cmd = new SqlCommand("SELECT * FROM t OFFSET " + Shaper.ParsePage(p) + " ROWS"); // SAFE
    }

    private class Shaper
    {
        public string ShapeAccount(string value) => value.Trim();

        public string FixedAccount(string value)
        {
            return "fixed";
        }

        public static int ParsePage(string value)
        {
            return int.Parse(value);
        }
    }
}

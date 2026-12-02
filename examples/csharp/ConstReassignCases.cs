using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Sabite yeniden atama (C#): değişkene sabit atanınca kirlilik o noktadan sonra düşer; dallarda
 * bütün dallar sabit atıyorsa.
 */
public class ConstReassignCases : ControllerBase
{
    [HttpGet("over")]
    public void Overwritten([FromQuery] string p)
    {
        var bar = p;
        bar = "constant";
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("over-again")]
    public void TaintedAgain([FromQuery] string p)
    {
        var bar = "constant";
        bar = p;
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("all")]
    public void AllBranches([FromQuery] string p)
    {
        var bar = p;
        if (p.Length > 3)
        {
            bar = "long";
        }
        else
        {
            bar = "short";
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("one")]
    public void OneBranch([FromQuery] string p)
    {
        var bar = p;
        if (p.Length > 3)
        {
            bar = "long";
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    // out argümanı sabiti bozar
    [HttpGet("out")]
    public void OutArgument([FromQuery] string p)
    {
        var bar = p;
        bar = "constant";
        Fill(p, ref bar);
        bar += p;
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("loop")]
    public void LoopCarried([FromQuery] string p)
    {
        var bar = "constant";
        foreach (var c in p)
        {
            using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
            bar = p;
        }
    }

    private static void Fill(string value, ref string target)
    {
        target = value;
    }
}

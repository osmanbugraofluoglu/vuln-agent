using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Sabit koşullu ölü dal (C#): koşul derleme zamanında hesaplanabiliyorsa çalışmayan dal akıştan
 * çıkar. Her kalıbın ölü (SAFE) ve canlı (VULN) hali var.
 */
public class DeadBranchCases : ControllerBase
{
    private const int Limit = 10;

    [HttpGet("dead-ternary")]
    public void DeadTernary([FromQuery] string p)
    {
        var num = 86;
        var bar = (7 * 42) - num > 200 ? "constant" : p;
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("live-ternary")]
    public void LiveTernary([FromQuery] string p)
    {
        var num = 196;
        var bar = (7 * 42) - num > 200 ? "constant" : p;
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("dead-else")]
    public void DeadElse([FromQuery] string p)
    {
        string bar;
        if (Limit < 20)
        {
            bar = "constant";
        }
        else
        {
            bar = p;
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("live-else")]
    public void LiveElse([FromQuery] string p)
    {
        string bar;
        if (Limit > 20)
        {
            bar = "constant";
        }
        else
        {
            bar = p;
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("changed")]
    public void ChangedVariable([FromQuery] string p)
    {
        var num = 86;
        num += p.Length;
        var bar = (7 * 42) - num > 200 ? "constant" : p;
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

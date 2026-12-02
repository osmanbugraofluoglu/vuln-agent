using System.Collections.Generic;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Koleksiyonda sabit indeks (C#): liste[1] / RemoveAt(0) sonrası liste[0] / dizi[1] sadece o
 * elemanın değerini taşır; izlenemiyorsa bütün liste kirli sayılır.
 */
public class ListIndexCases : ControllerBase
{
    [HttpGet("clean-el")]
    public void CleanElement([FromQuery] string p)
    {
        var values = new List<string>();
        values.Add("safe");
        values.Add(p);
        values.Add("moresafe");
        values.RemoveAt(0);
        var bar = values[1];
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("tainted-el")]
    public void TaintedElement([FromQuery] string p)
    {
        var values = new List<string>();
        values.Add("safe");
        values.Add(p);
        values.Add("moresafe");
        values.RemoveAt(0);
        var bar = values[0];
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("clean-arr")]
    public void CleanArray([FromQuery] string p)
    {
        var parts = new[] { "a", p, "c" };
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + parts[2] + "'"); // SAFE
    }

    [HttpGet("tainted-arr")]
    public void TaintedArray([FromQuery] string p)
    {
        var parts = new[] { "a", p, "c" };
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + parts[1] + "'"); // VULN CWE-89
    }

    [HttpGet("escaped")]
    public void EscapedList([FromQuery] string p)
    {
        var values = new List<string>();
        values.Add("safe");
        values.Add(p);
        values.Reverse();
        var bar = values[0];
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

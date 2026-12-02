using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Switch (C#): seçici sabitse sadece seçilen case geçerli.
 */
public class SwitchCases : ControllerBase
{
    [HttpGet("sw-unselected")]
    public void UnselectedCase([FromQuery] string p)
    {
        string bar;
        var guess = "ABC";
        var target = guess[1];
        switch (target)
        {
            case 'A':
                bar = p;
                break;
            case 'B':
                bar = "bob";
                break;
            default:
                bar = p;
                break;
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("sw-selected")]
    public void SelectedCase([FromQuery] string p)
    {
        string bar;
        var guess = "ABC";
        var target = guess[0];
        switch (target)
        {
            case 'A':
                bar = p;
                break;
            case 'B':
                bar = "bob";
                break;
            default:
                bar = "other";
                break;
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("sw-arm")]
    public void UnselectedArm([FromQuery] string p)
    {
        var target = 2;
        var bar = target switch { 1 => p, _ => "other" };
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // SAFE
    }

    [HttpGet("sw-arm-sel")]
    public void SelectedArm([FromQuery] string p)
    {
        var target = 1;
        var bar = target switch { 1 => p, _ => "other" };
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }

    [HttpGet("sw-unknown")]
    public void UnknownSelector([FromQuery] string p)
    {
        string bar;
        switch (p.Length)
        {
            case 1:
                bar = p;
                break;
            default:
                bar = "other";
                break;
        }
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + bar + "'"); // VULN CWE-89
    }
}

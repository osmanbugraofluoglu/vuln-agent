using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

/*
 * Çağrı hedefi çözümleme 1/2 (C#): yardımcılar kirli veriyi döndürür. Aynı adlıları
 * CallTargetConstant.cs'te sabit döndürür; iki dosya birbirini etkilememeli.
 */
public class CallTargetTainted : ControllerBase
{
    private readonly TaintedPicker _picker = new TaintedPicker();

    [HttpGet("ct-own")]
    public void Own([FromQuery] string raw)
    {
        var v = PickValue(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ct-this")]
    public void OwnThis([FromQuery] string raw)
    {
        var v = this.PickValue(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ct-created")]
    public void Created([FromQuery] string raw)
    {
        var v = new TaintedPicker().PickTyped(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ct-field")]
    public void Field([FromQuery] string raw)
    {
        var v = _picker.PickTyped(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ct-interface")]
    public void ViaInterface([FromQuery] string raw, [FromServices] ITaintedSource source)
    {
        var v = source.PickVirtual(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ct-local")]
    public void Local([FromQuery] string raw)
    {
        string PickLocal(string s) => s;
        var v = PickLocal(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    private string PickValue(string s)
    {
        return s;
    }
}

public class TaintedPicker
{
    public string PickTyped(string s) => s;
}

public interface ITaintedSource
{
    string PickVirtual(string s);
}

public class TaintedSource : ITaintedSource
{
    public string PickVirtual(string s) => s;
}

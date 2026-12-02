using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

/*
 * Çağrı hedefi çözümleme 2/2 (C#): CallTargetTainted.cs ile aynı adlı yardımcılar burada
 * sabit döndürür; diğer dosya yüzünden bulgu çıkmamalı.
 */
public class CallTargetConstant : ControllerBase
{
    private readonly ConstantPicker _picker = new ConstantPicker();

    [HttpGet("ct-own")]
    public void Own([FromQuery] string raw)
    {
        var v = PickValue(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ct-this")]
    public void OwnThis([FromQuery] string raw)
    {
        var v = this.PickValue(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ct-created")]
    public void Created([FromQuery] string raw)
    {
        var v = new ConstantPicker().PickTyped(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ct-field")]
    public void Field([FromQuery] string raw)
    {
        var v = _picker.PickTyped(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ct-interface")]
    public void ViaInterface([FromQuery] string raw, [FromServices] IConstantSource source)
    {
        var v = source.PickVirtual(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ct-local")]
    public void Local([FromQuery] string raw)
    {
        string PickLocal(string s) => "uptime";
        var v = PickLocal(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    private string PickValue(string s)
    {
        return "uptime";
    }
}

public class ConstantPicker
{
    public string PickTyped(string s) => "uptime";
}

public interface IConstantSource
{
    string PickVirtual(string s);
}

public class ConstantSource : IConstantSource
{
    public string PickVirtual(string s) => "uptime";
}

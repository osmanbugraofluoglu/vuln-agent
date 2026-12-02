using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

/*
 * Sözlükte ardışık yeniden atama (C#): son atama geçerlidir. Anahtarda tire, okumada (string) dönüşümü.
 */
public class MapReassignCases : ControllerBase
{
    [HttpGet("map-cast")]
    public void CastDash([FromQuery] string raw)
    {
        var map = new Dictionary<string, object>();
        map["part-1"] = "uptime";
        map["part-2"] = raw;
        var v = (string) map["part-2"];
        v = (string) map["part-1"];
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("map-cast-dirty")]
    public void CastDashDirty([FromQuery] string raw)
    {
        var map = new Dictionary<string, object>();
        map["part-1"] = "uptime";
        map["part-2"] = raw;
        var v = (string) map["part-1"];
        v = (string) map["part-2"];
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("map-plain")]
    public void NoCast([FromQuery] string raw)
    {
        Dictionary<string, string> map = new();
        map.Add("part-1", "uptime");
        map.Add("part-2", raw);
        string v = map["part-2"];
        v = map["part-1"];
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("map-init")]
    public void Initializer([FromQuery] string raw)
    {
        var map = new Dictionary<string, string> { ["part-1"] = "uptime", ["part-2"] = raw };
        string v = map["part-2"];
        v = map["part-1"];
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("map-overwritten")]
    public void KeyOverwritten([FromQuery] string raw)
    {
        var map = new Dictionary<string, string>();
        map["part-1"] = "uptime";
        map["part-1"] = raw;
        string v = raw;
        v = map["part-1"];
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }
}

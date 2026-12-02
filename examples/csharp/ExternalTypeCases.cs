using System.Collections.Generic;
using System.Diagnostics;
using Acme.Parts;
using Microsoft.AspNetCore.Mvc;

/*
 * Programda tanımı olmayan türdeki nesnede çağrı (C#): sonuç argümanının değerini taşır; argüman
 * sabitse ya da tür bilinen bir kütüphaneninse temiz.
 */
public class ExternalTypeCases : ControllerBase
{
    private readonly IWidget _widget;

    public ExternalTypeCases(IWidget widget)
    {
        _widget = widget;
    }

    [HttpGet("ext-tainted")]
    public void Tainted([FromQuery] string raw)
    {
        var v = _widget.Handle(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ext-constant")]
    public void Constant([FromQuery] string raw)
    {
        var v = _widget.Handle("uptime");
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ext-local")]
    public void ThroughLocal([FromQuery] string raw)
    {
        var v = Handle(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    // Aynı ad ve parametre sayısı: _widget.Handle kendi kendini çağırma değildir
    private string Handle(string s)
    {
        return _widget.Handle(s);
    }

    [HttpGet("ext-declared")]
    public void DeclaredOnly([FromQuery] string raw, [FromServices] ITextMapper mapper)
    {
        var v = mapper.Map(raw);
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    [HttpGet("ext-lookup")]
    public void Lookup([FromQuery] string raw)
    {
        var v = _widget.FindCommand(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    [HttpGet("ext-known")]
    public void KnownLibrary([FromQuery] string raw, [FromServices] System.Random random)
    {
        var v = random.Handle(raw);
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }
}

public interface ITextMapper
{
    string Map(string s);
}

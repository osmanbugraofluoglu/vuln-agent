using System.Collections.Generic;
using System.Diagnostics;
using Acme.Web;
using Microsoft.AspNetCore.Http;

/*
 * Kaynak sarmalayıcı (C#): yapıcısına istek nesnesi verilen, sınıfı programda tanımlı olmayan
 * nesnenin okuma metotları girdi kaynağıdır.
 */
public class SourceWrapperCases
{
    private static readonly HashSet<string> Tools = new HashSet<string> { "uptime", "df" };
    private readonly ParamBag _shared;

    public SourceWrapperCases(HttpContext context)
    {
        _shared = new ParamBag(context);
    }

    private void Local(HttpRequest request)
    {
        var bag = new ParamBag(request);
        var v = bag.GetField("v");
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    private void Implicit(HttpContext context)
    {
        ParamBag bag = new(context.Request);
        Process.Start("/bin/sh", "-c " + bag.ReadField("v")); // VULN CWE-78
    }

    private void Field()
    {
        var v = _shared.GetString("v");
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    private void Reassigned(HttpRequest request)
    {
        var bag = new ParamBag(request);
        var v = bag.GetField("v");
        v = "uptime";
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    private void Allowed(HttpRequest request)
    {
        var bag = new ParamBag(request);
        var v = bag.GetField("v");
        if (!Tools.Contains(v))
        {
            return;
        }
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    private void NotRequest(int size)
    {
        var bag = new ParamBag(size);
        Process.Start("/bin/sh", "-c " + bag.GetField("v")); // SAFE
    }

    private void OwnConstant(HttpRequest request)
    {
        var bag = new FixedBag(request);
        Process.Start("/bin/sh", "-c " + bag.GetField("v")); // SAFE
    }
}

public class FixedBag
{
    public FixedBag(HttpRequest request)
    {
    }

    public string GetField(string name) => "uptime";
}

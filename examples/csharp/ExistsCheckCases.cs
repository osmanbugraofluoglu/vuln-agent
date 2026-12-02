using System;
using System.IO;
using Microsoft.AspNetCore.Mvc;

/*
 * Varlık kontrolü (File.Exists / Directory.Exists) yolu doğrulamaz: ardından aynı yolla dosya açmak
 * bulgu. Gerçek doğrulama (izin listesi, normalize + StartsWith) temizler.
 */
public class ExistsCheckCases : Controller
{
    private const string Dir = "/srv/data/";

    [HttpGet("ex-read")]
    public string Read([FromQuery] string file)
    {
        string path = Dir + file;
        if (System.IO.File.Exists(path))
        {
            return System.IO.File.ReadAllText(path); // VULN CWE-22
        }
        return "";
    }

    [HttpGet("ex-early")]
    public string Early([FromQuery] string file)
    {
        string path = Dir + file;
        if (!System.IO.File.Exists(path))
        {
            return "";
        }
        using (StreamReader sr = new StreamReader(path)) // VULN CWE-22
        {
            return sr.ReadToEnd();
        }
    }

    [HttpGet("ex-ternary")]
    public string Ternary([FromQuery] string file)
    {
        return System.IO.File.Exists(file) ? System.IO.File.ReadAllText(file) : ""; // VULN CWE-22
    }

    [HttpGet("ex-dir")]
    public string[] Folder([FromQuery] string file)
    {
        if (!Directory.Exists(file))
        {
            throw new ArgumentException("f");
        }
        return Directory.GetFiles(file); // VULN CWE-22
    }

    [HttpGet("ex-dironly")]
    public bool FolderOnly([FromQuery] string file)
    {
        return Directory.Exists(Dir + file); // VULN CWE-22
    }

    [HttpGet("ex-helper")]
    public string Helper([FromQuery] string file)
    {
        if (Present(file))
        {
            return System.IO.File.ReadAllText(file); // VULN CWE-22
        }
        return "";
    }

    private static bool Present(string p)
    {
        return System.IO.File.Exists(p); // VULN CWE-22
    }

    [HttpGet("ex-safe")]
    public string Safe([FromQuery] string file)
    {
        string path = Path.GetFullPath(Dir + file);
        if (!path.StartsWith(Dir, StringComparison.Ordinal) || !System.IO.File.Exists(path))
        {
            return "";
        }
        return System.IO.File.ReadAllText(path); // SAFE
    }

    [HttpGet("ex-const")]
    public string Constant()
    {
        return System.IO.File.Exists("a.txt") ? System.IO.File.ReadAllText("a.txt") : ""; // SAFE
    }
}

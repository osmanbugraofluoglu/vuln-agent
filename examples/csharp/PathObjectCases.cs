using System;
using System.IO;
using Microsoft.AspNetCore.Mvc;

/*
 * Kirli yolla dosya nesnesi oluşturmak tek başına CWE-22 (C#).
 */
public class PathObjectCases : Controller
{
    private const string Dir = "/srv/data/";

    [HttpGet("po-info")]
    public IActionResult Info([FromQuery] string file)
    {
        var info = new FileInfo(Dir + file); // VULN CWE-22
        return Json(info.Exists);
    }

    [HttpGet("po-dir")]
    public IActionResult Folder([FromQuery] string file)
    {
        DirectoryInfo d = new(Path.Combine(Dir, file)); // VULN CWE-22
        return Json(d.GetFiles().Length);
    }

    [HttpGet("po-combine")]
    public IActionResult Combined([FromQuery] string file)
    {
        var path = Path.Combine(Dir, file);
        System.IO.File.Delete(path); // VULN CWE-22
        return Ok();
    }

    [HttpGet("po-exists")]
    public IActionResult Exists([FromQuery] string file)
    {
        var path = Path.Combine(Dir, file);
        return Json(System.IO.File.Exists(path)); // VULN CWE-22
    }

    [HttpGet("po-exists-read")]
    public IActionResult ExistsThenRead([FromQuery] string file)
    {
        var path = Path.Combine(Dir, file);
        if (!System.IO.File.Exists(path))
        {
            return NotFound();
        }
        return Content(System.IO.File.ReadAllText(path)); // VULN CWE-22
    }

    [HttpGet("po-const")]
    public IActionResult Constant()
    {
        var info = new FileInfo(Dir + "a.txt"); // SAFE
        return Json(info.Exists);
    }

    [HttpGet("po-name")]
    public IActionResult NameOnly([FromQuery] string file)
    {
        var info = new FileInfo(file); // SAFE
        return Json(info.Name);
    }

    [HttpGet("po-leaf")]
    public IActionResult Leaf([FromQuery] string file)
    {
        var info = new FileInfo(Path.Combine(Dir, Path.GetFileName(file))); // SAFE
        return Json(info.Exists);
    }

    [HttpGet("po-guard")]
    public IActionResult Guarded([FromQuery] string file)
    {
        var full = Path.GetFullPath(Path.Combine(Dir, file));
        if (!full.StartsWith(Dir, StringComparison.Ordinal))
        {
            return BadRequest();
        }
        var info = new FileInfo(full); // SAFE
        return Json(System.IO.File.Exists(full)); // SAFE
    }
}

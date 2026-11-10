using Microsoft.AspNetCore.Mvc;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Encodings.Web;

namespace SecurityBenchmark;

[ApiController]
[Route("api/resources")]
public class WebSecurityCases : ControllerBase
{
    private readonly VulnerableResourceService _vulnerable;
    private readonly SafeResourceService _safe;

    public WebSecurityCases(
        VulnerableResourceService vulnerable,
        SafeResourceService safe)
    {
        _vulnerable = vulnerable;
        _safe = safe;
    }

    [HttpGet("execute")]
    public IActionResult Execute()
    {
        string command = Request.Query["command"];
        return Ok(_vulnerable.Execute(command));
    }

    // SAFE: Fixed executable, whitelist and separate process arguments are used.
    [HttpGet("execute-safe")]
    public IActionResult ExecuteSafe([FromQuery] string filename)
    {
        return Ok(_safe.Execute(filename));
    }

    [HttpGet("file")]
    public IActionResult File([FromQuery] string filename)
    {
        return Content(_vulnerable.ReadFile(filename));
    }

    // SAFE: The resolved path must remain inside the designated directory.
    [HttpGet("file-safe")]
    public IActionResult FileSafe([FromQuery] string filename)
    {
        return Content(_safe.ReadFile(filename));
    }

    [HttpGet("render")]
    public IActionResult Render([FromQuery] string message)
    {
        return Content(
            "<html><body><div>" + message + "</div></body></html>",
            "text/html"); // VULN CWE-79
    }

    // SAFE: HTML encoding prevents user input from being interpreted as markup.
    [HttpGet("render-safe")]
    public IActionResult RenderSafe([FromQuery] string message)
    {
        string encoded = HtmlEncoder.Default.Encode(message);
        return Content(
            "<html><body><div>" + encoded + "</div></body></html>",
            "text/html"); // SAFE
    }
}

public class VulnerableResourceService
{
    private readonly VulnerableResourceRepository _repository;

    public VulnerableResourceService(VulnerableResourceRepository repository)
    {
        _repository = repository;
    }

    public string Execute(string command)
    {
        return _repository.Execute(command);
    }

    public string ReadFile(string filename)
    {
        return _repository.ReadFile(filename);
    }
}

public class VulnerableResourceRepository
{
    public string Execute(string command)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            Arguments = "-c \"" + command + "\"",
            UseShellExecute = false,
            RedirectStandardOutput = true
        };

        using var process = Process.Start(startInfo)!; // VULN CWE-78
        return process.StandardOutput.ReadToEnd();
    }

    public string ReadFile(string filename)
    {
        string path = Path.Combine("/var/app/uploads", filename);
        return System.IO.File.ReadAllText(path); // VULN CWE-22
    }
}

public class SafeResourceService
{
    private readonly SafeResourceRepository _repository;

    public SafeResourceService(SafeResourceRepository repository)
    {
        _repository = repository;
    }

    public string Execute(string filename)
    {
        return _repository.Execute(filename);
    }

    public string ReadFile(string filename)
    {
        return _repository.ReadFile(filename);
    }
}

public class SafeResourceRepository
{
    // SAFE: Only predefined filenames are accepted and shell execution is avoided.
    public string Execute(string filename)
    {
        var allowedFiles = new HashSet<string>
        {
            "report.txt", "summary.txt"
        };

        if (filename == null || !allowedFiles.Contains(filename))
            throw new ArgumentException("Invalid filename");

        string basePath = Path.GetFullPath("/var/app/uploads");
        string targetPath = Path.GetFullPath(
            Path.Combine(basePath, filename));

        string prefix = basePath + Path.DirectorySeparatorChar;

        if (!targetPath.StartsWith(prefix, StringComparison.Ordinal)
            || !System.IO.File.Exists(targetPath))
            throw new UnauthorizedAccessException("Invalid file path");

        var startInfo = new ProcessStartInfo
        {
            FileName = "/usr/bin/cat",
            WorkingDirectory = basePath,
            UseShellExecute = false,
            RedirectStandardOutput = true
        };

        startInfo.ArgumentList.Add(targetPath);

        using var process = Process.Start(startInfo)!; // SAFE
        return process.StandardOutput.ReadToEnd();
    }

    // SAFE: Normalization and directory containment validation prevent traversal.
    public string ReadFile(string filename)
    {
        string basePath = Path.GetFullPath("/var/app/uploads");
        string targetPath = Path.GetFullPath(
            Path.Combine(basePath, filename));

        string prefix = basePath + Path.DirectorySeparatorChar;

        if (!targetPath.StartsWith(prefix, StringComparison.Ordinal)
            || !System.IO.File.Exists(targetPath))
        {
            throw new UnauthorizedAccessException("Invalid file path");
        }

        return System.IO.File.ReadAllText(targetPath); // SAFE
    }
}


using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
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

    // User input is passed through multiple layers to a shell command.
    [HttpGet("execute")]
    public IActionResult Execute()
    {
        string command = Request.Query["command"];
        return Ok(_vulnerable.Execute(command));
    }

    // Safe command execution using a fixed executable and argument list.
    [HttpGet("execute-safe")]
    public IActionResult ExecuteSafe([FromQuery] string filename)
    {
        return Ok(_safe.Execute(filename));
    }

    // User-controlled path reaches a file-reading operation.
    [HttpGet("file")]
    public IActionResult File([FromQuery] string filename)
    {
        return Content(_vulnerable.ReadFile(filename));
    }

    // Safe path resolution with directory containment validation.
    [HttpGet("file-safe")]
    public IActionResult FileSafe([FromQuery] string filename)
    {
        return Content(_safe.ReadFile(filename));
    }

    // Untrusted input is rendered directly as HTML.
    [HttpGet("render")]
    public IActionResult Render([FromQuery] string message)
    {
        return Content(
            "<html><body><div>" + message + "</div></body></html>",
            "text/html"); // VULN CWE-79
    }

    // HTML encoding prevents user input from being interpreted as markup.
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
    // User input is combined with a shell command.
    public string Execute(string command)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            Arguments = "-c \"" + command + "\"",
            UseShellExecute = false,
            RedirectStandardOutput = true
        };

        using var process = Process.Start(startInfo)!;
        return process.StandardOutput.ReadToEnd(); // VULN CWE-78
    }

    // User-controlled path is used without normalization or containment checks.
    public string ReadFile(string filename)
    {
        string path = Path.Combine("/var/app/uploads", filename);
        return File.ReadAllText(path); // VULN CWE-22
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
    // Only predefined commands and filenames are accepted.
    public string Execute(string filename)
    {
        var allowedFiles = new HashSet<string>
        {
            "report.txt", "summary.txt"
        };

        if (!allowedFiles.Contains(filename))
            throw new ArgumentException("Invalid filename");

        var startInfo = new ProcessStartInfo
        {
            FileName = "/usr/bin/cat",
            UseShellExecute = false,
            RedirectStandardOutput = true
        };

        startInfo.ArgumentList.Add(filename);

        using var process = Process.Start(startInfo)!;
        return process.StandardOutput.ReadToEnd();
    }

    // Canonical path validation ensures the target remains within the upload directory.
    public string ReadFile(string filename)
    {
        string basePath = Path.GetFullPath("/var/app/uploads");
        string targetPath = Path.GetFullPath(Path.Combine(basePath, filename));
        string prefix = basePath + Path.DirectorySeparatorChar;

        if (!targetPath.StartsWith(prefix, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("Invalid file path");

        return File.ReadAllText(targetPath);
    }
}

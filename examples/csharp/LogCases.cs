using System;
using log4net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

/*
 * Günlük (log) enjeksiyonu (CWE-117) örnekleri: dışarıdan gelen değer satır sonları
 * temizlenmeden günlüğe yazılıyor; saldırgan sahte kayıt satırları ekleyebilir. Etiket,
 * değerin günlük çağrısına verildiği satırdadır. SAFE ikizler CR / LF'yi siliyor ya da
 * değer dışarıdan gelmiyor.
 */
public class LogCases : ControllerBase
{
    private static readonly ILog Audit = LogManager.GetLogger(typeof(LogCases));
    private readonly ILogger<LogCases> _logger;

    public LogCases(ILogger<LogCases> logger)
    {
        _logger = logger;
    }

    [HttpPost("login")]
    public IActionResult Login([FromForm] string user)
    {
        _logger.LogWarning("Failed login for " + user); // VULN CWE-117
        return Unauthorized();
    }

    [HttpPost("login-safe")]
    public IActionResult LoginSafe([FromForm] string user)
    {
        var clean = user.Replace("\r", "").Replace("\n", "");
        _logger.LogWarning("Failed login for " + clean); // SAFE
        return Unauthorized();
    }

    [HttpGet("products")]
    public IActionResult SearchProducts([FromQuery] string q)
    {
        _logger.LogInformation("Search query: {Query}", q); // VULN CWE-117
        return Ok();
    }

    [HttpGet("health")]
    public IActionResult Health()
    {
        _logger.LogInformation("Health check at {Time}", DateTime.UtcNow); // SAFE
        return Ok();
    }

    [HttpGet("export")]
    public void Export()
    {
        Audit.Info("Export requested by " + Request.Headers["X-User"]); // VULN CWE-117
    }

    [HttpGet("export-safe")]
    public void ExportSafe()
    {
        Audit.Info("Export requested by " + Request.Headers["X-User"].ToString().Replace("\n", " ").Replace("\r", " ")); // SAFE
    }
}

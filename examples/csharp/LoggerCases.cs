using System;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

/*
 * Günlük kitaplıkları: NLog, log4net, Serilog, Microsoft ILogger. Mesaj (ve şablon) argümanları
 * hedef; seviye ve istisna argümanı değil.
 */
public class LoggerCases : Controller
{
    private static readonly NLog.Logger Nlogger = NLog.LogManager.GetCurrentClassLogger();
    private static readonly log4net.ILog Net = log4net.LogManager.GetLogger(typeof(LoggerCases));
    private readonly ILogger<LoggerCases> _ms;

    [HttpGet("lg-nlog")]
    public void NlogLevel([FromQuery] string name)
    {
        try
        {
            Run();
        }
        catch (Exception ex)
        {
            Nlogger.Log(NLog.LogLevel.Warn, ex, "failed for " + name); // VULN CWE-117
        }
    }

    [HttpGet("lg-nlog2")]
    public void NlogWarn([FromQuery] string name)
    {
        Nlogger.Warn("failed for " + name); // VULN CWE-117
    }

    [HttpGet("lg-shared")]
    public void Shared([FromQuery] string name)
    {
        Support.Logger.Log(NLog.LogLevel.Info, "name " + name); // VULN CWE-117
    }

    [HttpGet("lg-chain")]
    public void Chain([FromQuery] string name)
    {
        NLog.LogManager.GetCurrentClassLogger().Error("name " + name); // VULN CWE-117
    }

    [HttpGet("lg-net")]
    public void Log4Net([FromQuery] string name)
    {
        Net.Info("name " + name); // VULN CWE-117
        Net.Error("name " + name, new Exception("x")); // VULN CWE-117
    }

    [HttpGet("lg-serilog")]
    public void Serilog([FromQuery] string name)
    {
        Log.Information("name {Name}", name); // VULN CWE-117
        Log.ForContext<LoggerCases>().Warning("name " + name); // VULN CWE-117
        Log.Write(Serilog.Events.LogEventLevel.Error, "name " + name); // VULN CWE-117
    }

    [HttpGet("lg-ms")]
    public void Microsoft([FromQuery] string name)
    {
        _ms.LogInformation("name {Name}", name); // VULN CWE-117
        _ms.Log(LogLevel.Error, "name " + name); // VULN CWE-117
    }

    [HttpGet("lg-safe")]
    public void Safe([FromQuery] string name)
    {
        try
        {
            Run();
        }
        catch (Exception ex)
        {
            Nlogger.Log(NLog.LogLevel.Warn, ex, "failed"); // SAFE
            Support.Logger.Log(NLog.LogLevel.Info, "name " + name.Replace("\n", "").Replace("\r", "")); // SAFE
            Log.Write(Serilog.Events.LogEventLevel.Error, ex, "failed"); // SAFE
        }
    }

    [HttpGet("lg-notlogger")]
    public void NotLogger([FromQuery] string name)
    {
        Support.Board.Info("name " + name); // SAFE
        Math.Log(name.Length); // SAFE
    }

    private void Run()
    {
    }
}

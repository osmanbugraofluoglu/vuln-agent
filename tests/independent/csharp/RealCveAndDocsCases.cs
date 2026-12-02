using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Bench.RealCve
{
    public class AppDbContext : DbContext
    {
        public DbSet<UserRecord> Users { get; set; }
    }

    public class UserRecord
    {
        public int Id { get; set; }
        public string Username { get; set; }
    }

    [ApiController]
    [Route("cve")]
    public class RealCveAndDocsCases : ControllerBase
    {
        private const string FallbackAdminSecret = "P@ssw0rd_Exchange_2026!"; // VULN CWE-798
        private static readonly HashSet<string> AllowedHosts = new HashSet<string> { "api.microsoft.com", "cve.org" };
        private readonly AppDbContext _db;
        private readonly HttpClient _http;
        private readonly ILogger<RealCveAndDocsCases> _logger;

        public RealCveAndDocsCases(AppDbContext db, HttpClient http, ILogger<RealCveAndDocsCases> logger)
        {
            _db = db;
            _http = http;
            _logger = logger;
        }

        // Microsoft Docs EF Core Security Warning: Interpolated string passed to FromSqlRaw
        [HttpGet("ef/search-unsafe")]
        public IActionResult EfFromSqlRawUnsafe([FromQuery] string user)
        {
            var results = _db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Username = '{user}'"); // VULN CWE-89
            return Ok(results);
        }

        // Microsoft Docs EF Core Remediation: Parameterized placeholder in FromSqlRaw
        [HttpGet("ef/search-safe")]
        public IActionResult EfFromSqlRawSafe([FromQuery] string user)
        {
            var results = _db.Users.FromSqlRaw("SELECT * FROM Users WHERE Username = {0}", user); // SAFE
            return Ok(results);
        }

        // CVE-2018-1002200 (Zip-Slip Path Traversal): Combining archive entry name without canonical boundary check
        [HttpPost("archive/extract-unsafe")]
        public IActionResult ZipSlipExtractUnsafe([FromQuery] string entryName)
        {
            string destDir = "/srv/extracts/";
            string fullPath = Path.Combine(destDir, entryName);
            return Ok(System.IO.File.ReadAllText(fullPath)); // VULN CWE-22
        }

        // CVE-2018-1002200 Official Fix Pattern: Path.GetFullPath + StartsWith base directory verification
        [HttpPost("archive/extract-safe")]
        public IActionResult ZipSlipExtractSafe([FromQuery] string entryName)
        {
            string destDir = Path.GetFullPath("/srv/extracts/");
            string fullPath = Path.GetFullPath(Path.Combine(destDir, entryName));
            if (!fullPath.StartsWith(destDir, StringComparison.Ordinal))
            {
                return Forbid();
            }
            return Ok(System.IO.File.ReadAllText(fullPath)); // SAFE
        }

        // Microsoft Security Advisory (.NET BinaryFormatter CWE-502): Deserializing untrusted stream
        [HttpPost("rpc/deserialize-unsafe")]
        public IActionResult BinaryFormatterUnsafe([FromQuery] string payload)
        {
            byte[] bytes = Convert.FromBase64String(payload);
            using var ms = new MemoryStream(bytes);
            var bf = new BinaryFormatter();
            object result = bf.Deserialize(ms); // VULN CWE-502
            return Ok(result);
        }

        // Microsoft Docs Safe Serialization Alternative: System.Text.Json
        [HttpPost("rpc/deserialize-safe")]
        public IActionResult JsonSerializerSafe([FromQuery] string payload)
        {
            var result = JsonSerializer.Deserialize<UserRecord>(payload); // SAFE
            return Ok(result);
        }

        // Microsoft Docs XmlDocument XXE Advisory (CWE-611): Custom XmlUrlResolver enabled
        [HttpPost("soap/parse-unsafe")]
        public IActionResult XmlResolverUnsafe([FromQuery] string soapXml)
        {
            var xmlDoc = new XmlDocument();
            xmlDoc.XmlResolver = new XmlUrlResolver();
            xmlDoc.LoadXml(soapXml); // VULN CWE-611
            return Ok(xmlDoc.InnerText);
        }

        // Microsoft Docs XXE Remediation: Setting XmlResolver to null
        [HttpPost("soap/parse-safe")]
        public IActionResult XmlResolverSafe([FromQuery] string soapXml)
        {
            var xmlDoc = new XmlDocument();
            xmlDoc.XmlResolver = null;
            xmlDoc.LoadXml(soapXml); // SAFE
            return Ok(xmlDoc.InnerText);
        }

        // OWASP SSRF in .NET (CWE-918): Unvalidated URI passed to HttpClient
        [HttpGet("proxy/fetch-unsafe")]
        public async Task<IActionResult> ProxyFetchUnsafe([FromQuery] string endpoint)
        {
            string body = await _http.GetStringAsync(endpoint); // VULN CWE-918
            return Ok(body);
        }

        // Host Allow-list SSRF Remediation
        [HttpGet("proxy/fetch-safe")]
        public async Task<IActionResult> ProxyFetchSafe([FromQuery] string endpoint)
        {
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || !AllowedHosts.Contains(uri.Host))
            {
                return BadRequest();
            }
            string body = await _http.GetStringAsync(uri); // SAFE
            return Ok(body);
        }

        // Microsoft Docs Open Redirect Prevention (CWE-601)
        [HttpGet("account/login-redirect-unsafe")]
        public IActionResult LoginRedirectUnsafe([FromQuery] string returnUrl)
        {
            return Redirect(returnUrl); // VULN CWE-601
        }

        // Microsoft Docs Open Redirect Fix: Url.IsLocalUrl check
        [HttpGet("account/login-redirect-safe")]
        public IActionResult LoginRedirectSafe([FromQuery] string returnUrl)
        {
            if (!Url.IsLocalUrl(returnUrl))
            {
                return Redirect("/");
            }
            return Redirect(returnUrl); // SAFE
        }

        // CWE-78 OS Command Injection via cmd.exe /c
        [HttpGet("diag/ping-unsafe")]
        public IActionResult DiagPingUnsafe([FromQuery] string target)
        {
            var psi = new ProcessStartInfo("cmd.exe", "/c ping -n 1 " + target); // VULN CWE-78
            psi.RedirectStandardOutput = true;
            using var proc = Process.Start(psi);
            return Ok(proc.StandardOutput.ReadToEnd());
        }

        // Safe ArgumentList Execution without Shell
        [HttpGet("diag/ping-safe")]
        public IActionResult DiagPingSafe([FromQuery] string target)
        {
            if (!Regex.IsMatch(target, "^[a-zA-Z0-9.-]{1,64}$"))
            {
                return BadRequest();
            }
            var psi = new ProcessStartInfo("ping");
            psi.ArgumentList.Add("-n");
            psi.ArgumentList.Add("1");
            psi.ArgumentList.Add(target); // SAFE
            psi.RedirectStandardOutput = true;
            using var proc = Process.Start(psi);
            return Ok(proc.StandardOutput.ReadToEnd());
        }

        // CWE-117 Log Injection via Forged Newlines
        [HttpPost("audit/login-unsafe")]
        public IActionResult LogLoginUnsafe([FromQuery] string user)
        {
            _logger.LogWarning("Invalid login for account: " + user); // VULN CWE-117
            return Unauthorized();
        }

        // CWE-117 Safe Log Sanitization
        [HttpPost("audit/login-safe")]
        public IActionResult LogLoginSafe([FromQuery] string user)
        {
            string cleanUser = user.Replace("\r", "").Replace("\n", "");
            _logger.LogWarning("Invalid login for account: " + cleanUser); // SAFE
            return Unauthorized();
        }

        // Microsoft Crypto Guidelines: Weak TripleDES, SHA1 & System.Random
        public byte[] legacyDotNetCryptoUnsafe(byte[] input)
        {
            using var sha1 = SHA1.Create(); // VULN CWE-328
            using var tdes = TripleDES.Create(); // VULN CWE-327
            var rng = new Random();
            int token = rng.Next(100000, 999999); // VULN CWE-330
            return sha1.ComputeHash(input);
        }

        // Microsoft Crypto Guidelines Safe: SHA256, AesGcm & RandomNumberGenerator
        public byte[] modernDotNetCryptoSafe(byte[] input)
        {
            using var sha256 = SHA256.Create(); // SAFE
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC; // SAFE
            int token = RandomNumberGenerator.GetInt32(100000, 999999); // SAFE
            return sha256.ComputeHash(input);
        }
    }
}

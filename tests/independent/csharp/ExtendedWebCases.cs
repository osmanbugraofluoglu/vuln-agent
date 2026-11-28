using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Bench.Controllers
{
    [ApiController]
    [Route("ext")]
    public class ExtendedWebCases : ControllerBase
    {
        private static readonly HashSet<string> AllowedHosts = new HashSet<string> { "api.example.com", "cdn.example.com" };
        private readonly ILogger<ExtendedWebCases> _logger;
        private readonly HttpClient _httpClient;

        public ExtendedWebCases(ILogger<ExtendedWebCases> logger, HttpClient httpClient)
        {
            _logger = logger;
            _httpClient = httpClient;
        }

        private string Normalize(string input)
        {
            return input == null ? "" : input.Trim();
        }

        [HttpPost("deserialize/unsafe")]
        public IActionResult DeserializeUnsafe([FromQuery] string data)
        {
            byte[] raw = Convert.FromBase64String(Normalize(data));
            using var ms = new MemoryStream(raw);
            var formatter = new BinaryFormatter();
            object obj = formatter.Deserialize(ms); // VULN CWE-502
            return Ok(obj.ToString());
        }

        [HttpPost("deserialize/safe")]
        public IActionResult DeserializeSafe([FromQuery] string json)
        {
            var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(Normalize(json)); // SAFE
            return Ok(dict);
        }

        [HttpPost("xml/unsafe")]
        public IActionResult ParseXmlUnsafe([FromQuery] string xml)
        {
            var doc = new XmlDocument();
            doc.LoadXml(xml); // VULN CWE-611
            return Ok(doc.DocumentElement?.Name);
        }

        [HttpPost("xml/safe")]
        public IActionResult ParseXmlSafe([FromQuery] string xml)
        {
            var doc = new XmlDocument();
            doc.XmlResolver = null;
            doc.LoadXml(xml); // SAFE
            return Ok(doc.DocumentElement?.Name);
        }

        [HttpGet("fetch/unsafe")]
        public async Task<IActionResult> FetchUnsafe([FromQuery] string url)
        {
            string content = await _httpClient.GetStringAsync(Normalize(url)); // VULN CWE-918
            return Ok(content);
        }

        [HttpGet("fetch/safe")]
        public async Task<IActionResult> FetchSafe([FromQuery] string url)
        {
            var uri = new Uri(Normalize(url));
            if (!AllowedHosts.Contains(uri.Host))
            {
                return BadRequest();
            }
            string content = await _httpClient.GetStringAsync(uri); // SAFE
            return Ok(content);
        }

        [HttpGet("redirect/unsafe")]
        public IActionResult RedirectUnsafe()
        {
            string target = Request.Query["next"].ToString();
            return Redirect(target); // VULN CWE-601
        }

        [HttpGet("redirect/safe")]
        public IActionResult RedirectSafe([FromQuery] string next)
        {
            if (!Url.IsLocalUrl(next))
            {
                return BadRequest();
            }
            return Redirect(next); // SAFE
        }

        [HttpGet("ldap/unsafe")]
        public IActionResult LdapUnsafe([FromQuery] string user)
        {
            using var searcher = new DirectorySearcher();
            searcher.Filter = "(uid=" + user + ")"; // VULN CWE-90
            return Ok(searcher.FindOne()?.Path);
        }

        [HttpGet("ldap/safe")]
        public IActionResult LdapSafe([FromQuery] string user)
        {
            if (!Regex.IsMatch(user, "^[a-zA-Z0-9_]{1,32}$"))
            {
                return BadRequest();
            }
            using var searcher = new DirectorySearcher();
            searcher.Filter = "(uid=" + user + ")"; // SAFE
            return Ok(searcher.FindOne()?.Path);
        }

        [HttpGet("xpath/unsafe")]
        public IActionResult XpathUnsafe([FromQuery] string name)
        {
            var doc = new XmlDocument();
            doc.LoadXml("<users/>");
            var node = doc.SelectSingleNode("//user[name='" + name + "']"); // VULN CWE-643
            return Ok(node?.InnerText);
        }

        [HttpGet("xpath/safe")]
        public IActionResult XpathSafe([FromQuery] string name)
        {
            if (!Regex.IsMatch(name, "^[a-zA-Z0-9_]{1,32}$"))
            {
                return BadRequest();
            }
            var doc = new XmlDocument();
            doc.LoadXml("<users/>");
            var node = doc.SelectSingleNode("//user[name='" + name + "']"); // SAFE
            return Ok(node?.InnerText);
        }

        [HttpPost("log/unsafe")]
        public IActionResult LogUnsafe([FromQuery] string username)
        {
            _logger.LogWarning("Failed login attempt for user: " + username); // VULN CWE-117
            return Ok();
        }

        [HttpPost("log/safe")]
        public IActionResult LogSafe([FromQuery] string username)
        {
            string clean = username.Replace("\r", "").Replace("\n", "");
            _logger.LogWarning("Failed login attempt for user: " + clean); // SAFE
            return Ok();
        }
    }
}

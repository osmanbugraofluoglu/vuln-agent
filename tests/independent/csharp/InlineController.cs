using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Bench.Controllers
{
    [ApiController]
    [Route("inline")]
    public class InlineController : ControllerBase
    {
        private static readonly HashSet<string> Sortable = new HashSet<string> { "username", "email", "created_at" };
        private readonly string _connectionString;

        public InlineController(string connectionString)
        {
            _connectionString = connectionString;
        }

        // Reads the first column of every row.
        private List<string> Collect(SqlCommand cmd)
        {
            var rows = new List<string>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                rows.Add(reader.GetString(0));
            }
            return rows;
        }

        // Single-function flow: Request.Query straight into a concatenated query.
        [HttpGet("sql/concat")]
        public IActionResult SqlConcat()
        {
            string name = Request.Query["name"].ToString();
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand("SELECT username FROM users WHERE username = '" + name + "'", conn); // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Single-function flow with interpolation.
        [HttpGet("sql/interpolated")]
        public IActionResult SqlInterpolated([FromQuery] string name)
        {
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand($"SELECT username FROM users WHERE username = '{name}'", conn); // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Single-function flow with cmd.CommandText.
        [HttpGet("sql/commandtext")]
        public IActionResult SqlCommandText()
        {
            string name = Request.Query["name"].ToString();
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT username FROM users WHERE username = '" + name + "'"; // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Single-function flow with StringBuilder.
        [HttpGet("sql/builder")]
        public IActionResult SqlBuilder([FromQuery] string name)
        {
            var sb = new StringBuilder("SELECT username FROM users WHERE username = '");
            sb.Append(name).Append('\'');
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand(sb.ToString(), conn); // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Insufficient sanitization: quote removal only. Still vulnerable.
        [HttpGet("sql/stripped")]
        public IActionResult SqlStripped([FromQuery] string name)
        {
            string cleaned = name.Replace("'", "");
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand("SELECT username FROM users WHERE username = '" + cleaned + "'", conn); // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Safe twin: parameterized query.
        [HttpGet("sql/parameterized")]
        public IActionResult SqlParameterized()
        {
            string name = Request.Query["name"].ToString();
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand("SELECT username FROM users WHERE username = @name", conn);
            cmd.Parameters.AddWithValue("@name", name); // SAFE
            return Ok(Collect(cmd));
        }

        // Safe twin: the id is parsed into an int first.
        [HttpGet("sql/by-id")]
        public IActionResult SqlById([FromQuery] string id)
        {
            if (!int.TryParse(id, out int parsed))
            {
                return BadRequest();
            }
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand($"SELECT username FROM users WHERE id = {parsed}", conn); // SAFE
            return Ok(Collect(cmd));
        }

        // Unsafe ORDER BY.
        [HttpGet("sql/order")]
        public IActionResult SqlOrder()
        {
            string sort = Request.Query["sort"].ToString();
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand("SELECT username FROM users ORDER BY " + sort, conn); // VULN CWE-89
            return Ok(Collect(cmd));
        }

        // Safe twin: whitelisted ORDER BY.
        [HttpGet("sql/order-safe")]
        public IActionResult SqlOrderSafe([FromQuery] string sort)
        {
            string col = Sortable.Contains(sort) ? sort : "username";
            using var conn = new SqlConnection(_connectionString);
            conn.Open();
            using var cmd = new SqlCommand("SELECT username FROM users ORDER BY " + col, conn); // SAFE
            return Ok(Collect(cmd));
        }

        // Single-function command injection through a shell.
        [HttpGet("cmd/interpolated")]
        public IActionResult CmdInterpolated()
        {
            string host = Request.Query["host"].ToString();
            var psi = new ProcessStartInfo("/bin/sh");
            psi.Arguments = $"-c \"nslookup {host}\""; // VULN CWE-78
            psi.RedirectStandardOutput = true;
            using var proc = Process.Start(psi);
            return Ok(proc.StandardOutput.ReadToEnd());
        }

        // Safe twin: whitelist and ArgumentList without a shell.
        [HttpGet("cmd/args")]
        public IActionResult CmdArgumentList([FromQuery] string host)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(host, "^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$"))
            {
                return BadRequest();
            }
            var psi = new ProcessStartInfo("nslookup");
            psi.ArgumentList.Add(host); // SAFE
            psi.RedirectStandardOutput = true;
            using var proc = Process.Start(psi);
            return Ok(proc.StandardOutput.ReadToEnd());
        }

        // Single-function path traversal.
        [HttpGet("file/combine")]
        public IActionResult FileCombine()
        {
            string name = Request.Query["name"].ToString();
            return Ok(System.IO.File.ReadAllText(Path.Combine("/srv/app/files/", name))); // VULN CWE-22
        }

        // Safe twin: the full path must stay under the base directory.
        [HttpGet("file/safe")]
        public IActionResult FileSafe([FromQuery] string name)
        {
            string full = Path.GetFullPath(Path.Combine("/srv/app/files/", name));
            if (!full.StartsWith("/srv/app/files/", StringComparison.Ordinal))
            {
                return Forbid();
            }
            return Ok(System.IO.File.ReadAllText(full)); // SAFE
        }

        // Single-function reflected XSS written to the response body.
        [HttpGet("xss/raw")]
        public async Task XssRaw()
        {
            string name = Request.Query["name"].ToString();
            Response.ContentType = "text/html";
            await Response.WriteAsync("<html><body><h1>Hello " + name + "</h1></body></html>"); // VULN CWE-79
        }

        // Safe twin: HTML encoded.
        [HttpGet("xss/encoded")]
        public async Task XssEncoded([FromQuery] string name)
        {
            Response.ContentType = "text/html";
            await Response.WriteAsync("<html><body><h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1></body></html>"); // SAFE
        }
    }
}

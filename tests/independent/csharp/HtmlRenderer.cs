using System.Net;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Infrastructure
{
    public class HtmlRenderer
    {
        // Reflected XSS through an interpolated string.
        public IActionResult RenderInterpolated(string name)
        {
            return new ContentResult { Content = $"<html><body><h1>Hello {name}</h1></body></html>", ContentType = "text/html" }; // VULN CWE-79
        }

        // Reflected XSS through concatenation.
        public IActionResult RenderConcat(string name)
        {
            return new ContentResult { Content = "<html><body><h1>Hello " + name + "</h1></body></html>", ContentType = "text/html" }; // VULN CWE-79
        }

        // Insufficient sanitization: only a literal <script> tag is removed, so <img onerror=...> and <svg onload=...> work. Still vulnerable.
        public IActionResult RenderStripped(string name)
        {
            string cleaned = Regex.Replace(name, "<script>", "", RegexOptions.IgnoreCase);
            return new ContentResult { Content = $"<html><body><h1>Hello {cleaned}</h1></body></html>", ContentType = "text/html" }; // VULN CWE-79
        }

        // Safe twin: HTML encoding.
        public IActionResult RenderEncoded(string name)
        {
            string safe = HtmlEncoder.Default.Encode(name);
            return new ContentResult { Content = $"<html><body><h1>Hello {safe}</h1></body></html>", ContentType = "text/html" }; // SAFE
        }

        // Safe twin: legacy WebUtility encoder.
        public IActionResult RenderWebUtility(string name)
        {
            return new ContentResult { Content = "<html><body><h1>Hello " + WebUtility.HtmlEncode(name) + "</h1></body></html>", ContentType = "text/html" }; // SAFE
        }

        // Safe twin: a number cannot carry markup.
        public IActionResult RenderNumber(int value)
        {
            return new ContentResult { Content = $"<html><body><h1>Visitor #{value}</h1></body></html>", ContentType = "text/html" }; // SAFE
        }
    }
}

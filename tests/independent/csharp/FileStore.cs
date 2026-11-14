using System;
using System.Collections.Generic;
using System.IO;

namespace Bench.Infrastructure
{
    public class FileStore
    {
        private const string BaseDir = "/srv/app/files/";
        private static readonly Dictionary<string, string> Allowed = new Dictionary<string, string>
        {
            { "readme", "readme.txt" },
            { "terms", "terms.txt" }
        };

        // Path.Combine does not stop ../ and discards BaseDir when name is absolute.
        public string ReadCombine(string name)
        {
            return File.ReadAllText(Path.Combine(BaseDir, name)); // VULN CWE-22
        }

        // Plain string concatenation onto the base directory.
        public byte[] ReadConcat(string name)
        {
            return File.ReadAllBytes(BaseDir + name); // VULN CWE-22
        }

        // Insufficient sanitization: one pass of ../ removal is bypassed by ....// and absolute paths. Still vulnerable.
        public string ReadStripped(string name)
        {
            string cleaned = name.Replace("../", "");
            return File.ReadAllText(BaseDir + cleaned); // VULN CWE-22
        }

        // Safe twin: the full path must stay under the base directory.
        public string ReadResolved(string name)
        {
            string full = Path.GetFullPath(Path.Combine(BaseDir, name));
            if (!full.StartsWith(BaseDir, StringComparison.Ordinal))
            {
                throw new UnauthorizedAccessException("path escapes base directory");
            }
            return File.ReadAllText(full); // SAFE
        }

        // Safe twin: only the last path element is kept.
        public string ReadNameOnly(string name)
        {
            string leaf = Path.GetFileName(name);
            return File.ReadAllText(Path.Combine(BaseDir, leaf)); // SAFE
        }

        // Safe twin: the user value is only a lookup key.
        public string ReadByKey(string key)
        {
            string file = Allowed.TryGetValue(key, out var value) ? value : "readme.txt";
            return File.ReadAllText(BaseDir + file); // SAFE
        }
    }
}

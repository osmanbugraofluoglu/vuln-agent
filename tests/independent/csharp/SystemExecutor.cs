using System;
using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Bench.Infrastructure
{
    public class SystemExecutor
    {
        private static readonly Regex HostPattern = new Regex("^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$");

        // Starts the process and returns its standard output.
        private string Run(ProcessStartInfo psi)
        {
            psi.RedirectStandardOutput = true;
            psi.UseShellExecute = false;
            using var proc = Process.Start(psi);
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit();
            return output;
        }

        // Host is concatenated into a shell command line.
        public string PingConcat(string host)
        {
            var psi = new ProcessStartInfo("/bin/sh");
            psi.Arguments = "-c \"ping -c 1 " + host + "\""; // VULN CWE-78
            return Run(psi);
        }

        // Host is interpolated into a shell command line.
        public string PingInterpolated(string host)
        {
            var psi = new ProcessStartInfo("/bin/sh");
            psi.Arguments = $"-c \"ping -c 1 {host}\""; // VULN CWE-78
            return Run(psi);
        }

        // Host is concatenated into the ProcessStartInfo constructor arguments.
        public string LookupInline(string host)
        {
            var psi = new ProcessStartInfo("/bin/sh", "-c \"nslookup " + host + "\""); // VULN CWE-78
            return Run(psi);
        }

        // Insufficient sanitization: ; and | are removed, but &, $(), backticks and newlines still work. Still vulnerable.
        public string PingStripped(string host)
        {
            string cleaned = host.Replace(";", "").Replace("|", "");
            var psi = new ProcessStartInfo("/bin/sh");
            psi.Arguments = $"-c \"ping -c 1 {cleaned}\""; // VULN CWE-78
            return Run(psi);
        }

        // Safe twin: strict hostname whitelist, no shell, host is one ArgumentList element.
        public string PingValidated(string host)
        {
            if (!HostPattern.IsMatch(host))
            {
                throw new ArgumentException("invalid host");
            }
            var psi = new ProcessStartInfo("ping");
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("1");
            psi.ArgumentList.Add(host); // SAFE
            return Run(psi);
        }

        // Safe twin: the count was parsed into an int by the service.
        public string PingCount(int count)
        {
            var psi = new ProcessStartInfo("ping");
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add(count.ToString()); // SAFE
            psi.ArgumentList.Add("127.0.0.1");
            return Run(psi);
        }

        // Safe: constant command line.
        public string ListFixed()
        {
            var psi = new ProcessStartInfo("/bin/ls", "-l /var/log/app"); // SAFE
            return Run(psi);
        }
    }
}

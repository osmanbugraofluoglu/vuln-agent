#define FULL
using System;
using System.Diagnostics;

/*
 * Önişlemci blokları (#if / #elif / #else) içindeki metotlar sınıfın normal üyesidir. Taban sınıf
 * programda tanımlı değil.
 */
namespace Acme.Preproc
{
    class PreprocCases : AbstractPart
    {
#if (!SKIPFIRST)
        public override void First()
        {
            string data = ReadInput();
            RunDirty(data);
        }

        private static string ReadInput()
        {
            return Console.ReadLine();
        }

        private void RunDirty(string data)
        {
            Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
        }

        private void FromHelper()
        {
            string data = ReadInput();
            Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
        }
#endif

#if (!SKIPSECOND)
        public override void Second()
        {
            RunClean("uptime");
            string data = ReadFixed();
            Process.Start("/bin/sh", "-c " + data); // SAFE
        }

        private static string ReadFixed()
        {
            return "uptime";
        }

        private void RunClean(string data)
        {
            Process.Start("/bin/sh", "-c " + data); // SAFE
        }
#elif PARTIAL
        private void ElifMethod()
        {
            string data = ReadElse();
            Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
        }
#else
        private static string ReadElse()
        {
            return Console.ReadLine();
        }
#endif

        private void Inside()
        {
#if FULL
            string data = "df";
            RunLocal(data);
#endif
        }

        private void RunLocal(string data)
        {
            Process.Start("/bin/sh", "-c " + data); // SAFE
        }
    }

    class OtherPreproc : AbstractPart
    {
#if (!SKIPFIRST)
        private readonly PreprocTool tool = new PreprocTool();

        public override void First()
        {
            string data = tool.Pick(Console.ReadLine());
            Process.Start("/bin/sh", "-c " + data); // SAFE
        }
#endif
    }

    class PreprocTool
    {
#if FULL
        public string Pick(string raw)
        {
            return "uptime";
        }
#endif
    }
}

#!/usr/bin/env python3
"""
Ölçek testi: her dosyasında aynı adlı metotlar (Bad, Good, Sink, Source, Execute, Handle) olan N
sentetik C# dosyası üretir (geçici klasörde; depoya yazılmaz), scan.py'yi çalıştırır, süreyi ve en
yüksek belleği yazar.

    .venv/Scripts/python.exe tests/perf_synthetic.py 1000
    .venv/Scripts/python.exe tests/perf_synthetic.py 600 --no-context
"""

import argparse
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TEMPLATE = """using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Web;

namespace Synth.Group@G@.Part@N@
{
class Unit@N@ : AbstractUnit
{
#if (!OMITFIRST)
    public override void Bad()
    {
        string data = Source();
        for (int i = 0; i < 1; i++)
        {
            data = Trim(data);
        }
        Sink(data);
        new Helper@N@().Execute(data);
        foreach (var unit in Registry.All())
        {
            unit.Execute(unit.Trim(data));
        }
        new Runner().Execute(data);
    }

    private static string Source()
    {
        return Console.ReadLine();
    }

    private static string Trim(string data)
    {
        return data.Trim();
    }

    private void Sink(string data)
    {
        Handle(data);
        using (SqlConnection c = Open())
        {
            using (SqlCommand cmd = new SqlCommand(null, c))
            {
                cmd.CommandText = "insert into users (name) values ('" + data + "')";
                cmd.ExecuteNonQuery();
            }
        }
    }
#endif
#if (!OMITSECOND)
    public override void Good()
    {
        Good1();
        Good2();
    }

    private void Good1()
    {
        string data = "constant";
        GoodSink(data);
        new Helper@N@().Execute(data);
    }

    private void Good2()
    {
        string data = Console.ReadLine();
        if (data != null)
        {
            int n;
            if (int.TryParse(data, out n))
            {
                Console.WriteLine("n: " + n);
            }
        }
        Handle(data);
    }

    private void GoodSink(string data)
    {
        Handle(data);
        Process.Start("/bin/sh", "-c " + data);
    }
#endif
    private void Handle(string data)
    {
        Log(data);
    }

    private void Log(string data)
    {
        Console.WriteLine(data);
    }

    private SqlConnection Open()
    {
        return new SqlConnection("Data Source=db;Initial Catalog=x");
    }
}

class Runner
{
    public void Execute(string data)
    {
        AbstractUnit unit = Registry.First();
        unit.Good();
    }
}

class Helper@N@
{
    public void Execute(string data)
    {
        Handle(data);
        Process.Start("/bin/sh", "-c " + data);
    }

    public void Handle(string data)
    {
        Console.WriteLine(data);
    }
}
}
"""


def generate(folder: Path, n: int):
    for i in range(n):
        d = folder / f"g{i // 100}"
        d.mkdir(exist_ok=True)
        (d / f"Unit{i}.cs").write_text(
            TEMPLATE.replace("@N@", str(i)).replace("@G@", str(i // 100)), encoding="utf-8")


def peak_memory(proc):
    """Alt sürecin en yüksek bellek kullanımı (MB); ölçülemezse None."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                (f, ctypes.c_size_t) for f in ("peak", "ws", "qpp", "qp", "qnp", "qn", "pf", "ppf")]
        fn = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        return c.peak / 2 ** 20 if fn(int(proc._handle), ctypes.byref(c), c.cb) else None
    import resource
    return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024


def child_python():
    """Windows'ta venv'in python.exe'si asıl yorumlayıcıyı başlatan bir kabuktur: bellek asıl
    süreçte ölçülsün diye o çalıştırılır."""
    return getattr(sys, "_base_executable", None) or sys.executable


def run(n, extra=(), timeout=3600):
    """n dosyayı tarar; (saniye, en yüksek MB, çıktının son satırları, bulgu dosyası yolu yok)."""
    import os
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        src.mkdir()
        generate(src, n)
        env = dict(os.environ, PYTHONIOENCODING="utf-8",
                   PYTHONPATH=os.pathsep.join(p for p in sys.path if "site-packages" in p))
        start = time.time()
        proc = subprocess.Popen(
            [child_python(), str(ROOT / "analysis" / "scan.py"), str(src),
             "-o", str(Path(tmp) / "f.json"), "--functions-output", str(Path(tmp) / "fn.json"),
             *extra], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        timer = threading.Timer(timeout, proc.kill)
        timer.start()
        out = proc.stdout.read().decode("utf-8", "replace")
        proc.stdout.close()
        proc.wait()
        timer.cancel()
        took = time.time() - start
        if proc.returncode:
            raise RuntimeError(f"scan.py hata verdi ({proc.returncode}, {took:.0f} sn):\n{out[-800:]}")
        return took, peak_memory(proc), out.strip()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Sentetik C# dosyalarıyla süre / bellek ölçümü.")
    ap.add_argument("files", type=int, nargs="?", default=500)
    ap.add_argument("--no-context", action="store_true")
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    took, mem, out = run(a.files, ["--no-context"] if a.no_context else [], a.timeout)
    print(out.splitlines()[0])
    print(f"{a.files} dosya: {took:.1f} sn, en yüksek bellek {mem:.0f} MB")

using System;
using System.Diagnostics;

/*
 * "Her çağıran temiz" birden çok seviyede: değer farklı sınıflardaki static metotlardan geçip hedefe
 * gidiyor. Zincirin başında sabit varsa bulgu yok, kirli girdi varsa bulgu.
 */
class DeepStart
{
    public void Clean()
    {
        string data = "uptime";
        DeepClean1.Sink(data);
    }

    public void Dirty()
    {
        string data = Console.ReadLine();
        DeepDirty1.Sink(data);
    }

    public void MixedClean()
    {
        DeepMixed1.Sink("df");
    }

    public void MixedDirty()
    {
        DeepMixed1.Sink(Console.ReadLine());
    }

    public void Loop()
    {
        DeepLoop.Down("w", 3);
    }
}

class DeepClean1
{
    public static void Sink(string data)
    {
        DeepClean2.Sink(data);
    }
}

class DeepClean2
{
    public static void Sink(string data)
    {
        DeepClean3.Sink(data);
    }
}

class DeepClean3
{
    public static void Sink(string data)
    {
        DeepClean4.Sink("-l " + data);
    }
}

class DeepClean4
{
    public static void Sink(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }
}

class DeepDirty1
{
    public static void Sink(string data)
    {
        DeepDirty2.Sink(data);
    }
}

class DeepDirty2
{
    public static void Sink(string data)
    {
        DeepDirty3.Sink(data);
    }
}

class DeepDirty3
{
    public static void Sink(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }
}

class DeepMixed1
{
    public static void Sink(string data)
    {
        DeepMixed2.Sink(data);
    }
}

class DeepMixed2
{
    public static void Sink(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }
}

class DeepLoop
{
    public static void Down(string data, int n)
    {
        if (n > 0)
        {
            Down(data, n - 1);
        }
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }
}

class DeepNoCaller1
{
    public static void Sink(string data)
    {
        DeepNoCaller2.Sink(data);
    }
}

class DeepNoCaller2
{
    public static void Sink(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }
}

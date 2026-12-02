using System;
using System.Diagnostics;

/*
 * Sınıf alanı üzerinden akış: bir metotta alana yazılan dış girdi, aynı sınıfın başka metodunda hedefe
 * gidiyor.
 */
class FieldFlowInstance
{
    private string data;
    private string fixedData;
    private string overwritten;
    private int size;

    public void Read()
    {
        data = Console.ReadLine();
        fixedData = "uptime";
        overwritten = Console.ReadLine();
        size = int.Parse(Console.ReadLine());
    }

    public void Run()
    {
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void RunThis()
    {
        string local = this.data;
        Process.Start("/bin/sh", "-c " + local); // VULN CWE-78
    }

    public void RunFixed()
    {
        Process.Start("/bin/sh", "-c " + fixedData); // SAFE
    }

    public void RunOverwritten()
    {
        overwritten = "df";
        Process.Start("/bin/sh", "-c " + overwritten); // SAFE
    }

    public void RunNumber()
    {
        Process.Start("/bin/sh", "-c sleep " + size); // SAFE
    }

    public void RunShadow(int n)
    {
        string data = "w";
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }
}

class FieldFlowStatic
{
    private static string command;

    public static void Load()
    {
        command = Console.ReadLine();
        Use();
    }

    private static void Use()
    {
        Process.Start("/bin/sh", "-c " + command); // VULN CWE-78
    }
}

class FieldFlowOther
{
    private string data = "uptime";

    public void Run()
    {
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }
}

class FieldFlowHolder
{
    private FieldFlowBox box = new FieldFlowBox();

    public void Fill()
    {
        box.Text = Console.ReadLine();
    }

    public void Run()
    {
        Process.Start("/bin/sh", "-c " + box.Id); // SAFE
    }
}

class FieldFlowBox
{
    public string Text { get; set; }
    public string Id { get; set; }
}

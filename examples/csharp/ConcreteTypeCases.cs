using System;
using System.Diagnostics;

/*
 * Soyut / sanal çağrı, değişkene atanan somut türle çözülür (metot içinde tek ve kesin atama).
 * Belirsizse bütün alt sınıflar aday kalır.
 */
abstract class ConcreteBase
{
    public abstract void Action(string data);
    public abstract string Pick(string data);
}

class ConcreteRun : ConcreteBase
{
    public override void Action(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public override string Pick(string data)
    {
        return data;
    }
}

class ConcreteFixed : ConcreteBase
{
    public override void Action(string data)
    {
        Process.Start("/bin/sh", "-c " + data); // SAFE
    }

    public override string Pick(string data)
    {
        return "uptime";
    }
}

class ConcreteTypeCases
{
    public void Dirty()
    {
        ConcreteBase b = new ConcreteRun();
        b.Action(Console.ReadLine());
    }

    public void Clean()
    {
        ConcreteBase b = new ConcreteFixed();
        b.Action("uptime");
    }

    public void Later()
    {
        ConcreteBase b;
        b = new ConcreteFixed();
        string v = b.Pick(Console.ReadLine());
        Process.Start("/bin/sh", "-c " + v); // SAFE
    }

    public void PickDirty()
    {
        ConcreteBase b = new ConcreteRun();
        string v = b.Pick(Console.ReadLine());
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    public void Ambiguous(bool flag)
    {
        ConcreteBase b = new ConcreteFixed();
        if (flag)
        {
            b = new ConcreteRun();
        }
        string v = b.Pick(Console.ReadLine());
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }

    public void Parameter(ConcreteBase b)
    {
        string v = b.Pick(Console.ReadLine());
        Process.Start("/bin/sh", "-c " + v); // VULN CWE-78
    }
}

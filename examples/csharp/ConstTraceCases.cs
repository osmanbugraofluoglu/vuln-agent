using System;
using System.Net;
using System.Security.Cryptography;
using System.Text;

/*
 * Sabit parola / anahtarın izlenmesi: kopya değişken, başka sınıfa parametre, if / else dalları.
 */
public class ConstTraceCases
{
    public void Copy()
    {
        string data = "Winter-2207!";
        string data2 = data;
        string data3 = data2;
        var c = new NetworkCredential("svc", data3); // VULN CWE-798
    }

    public void BlockCopy()
    {
        string copy;
        {
            string data = "Winter-2207!";
            copy = data;
        }
        {
            string data = copy;
            var c = new NetworkCredential("svc", data); // VULN CWE-798
        }
    }

    public void Branches(bool flag)
    {
        string data;
        if (flag)
        {
            data = "Winter-2207!";
        }
        else
        {
            data = "Summer-2207!";
        }
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }

    public void BranchInput(bool flag)
    {
        string data;
        if (flag)
        {
            data = "Winter-2207!";
        }
        else
        {
            data = Console.ReadLine();
        }
        var c = new NetworkCredential("svc", data); // SAFE
    }

    public void OtherClass()
    {
        string data = "Winter-2207!";
        ConstHop1.Sink(data);
    }

    public void OtherClassInput()
    {
        ConstSafeHop.Sink(Console.ReadLine());
    }

    public void OtherClassReturn()
    {
        string data = ConstHop1.Pick();
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }

    public void Virtual()
    {
        ConstSinkBase b = new ConstSinkImpl();
        b.Action("Winter-2207!");
    }

    public void Key(Aes aes, byte[] iv)
    {
        string data = "0123456789abcdef";
        ConstKeyHop.Sink(aes, data, iv);
    }
}

class ConstHop1
{
    public static void Sink(string data)
    {
        ConstHop2.Sink(data);
    }

    public static string Pick()
    {
        string data = "Autumn-2207!";
        return data;
    }
}

class ConstHop2
{
    public static void Sink(string password)
    {
        var c = new NetworkCredential("svc", password); // VULN CWE-798
    }
}

class ConstSafeHop
{
    public static void Sink(string data)
    {
        var c = new NetworkCredential("svc", data); // SAFE
    }
}

abstract class ConstSinkBase
{
    public abstract void Action(string data);
}

class ConstSinkImpl : ConstSinkBase
{
    public override void Action(string data)
    {
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }
}

class ConstSinkOther : ConstSinkBase
{
    public override void Action(string data)
    {
        var c = new NetworkCredential("svc", data); // SAFE
    }
}

class ConstKeyHop
{
    public static void Sink(Aes aes, string data, byte[] iv)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(data);
        var e = aes.CreateEncryptor(bytes, iv); // VULN CWE-321
    }
}

using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;

/*
 * Boş metin / null başlangıç değeri sır değildir (C#).
 */
public class EmptySecretCases
{
    public void EmptyThenRead(Aes aes, byte[] iv)
    {
        string data;
        data = "";
        try
        {
            data = Console.ReadLine();
        }
        catch (IOException)
        {
            data = string.Empty;
        }
        byte[] bytes = Encoding.UTF8.GetBytes(data);
        var e = aes.CreateEncryptor(bytes, iv); // SAFE
        var c = new NetworkCredential("svc", data); // SAFE
    }

    public void NullThenRead()
    {
        string data = null;
        using (StreamReader sr = new StreamReader("a.txt"))
        {
            data = sr.ReadLine();
        }
        var c = new NetworkCredential("svc", data); // SAFE
    }

    public void OnlyEmpty(Aes aes)
    {
        string data = "";
        var c = new NetworkCredential("svc", data); // SAFE
        aes.Key = Encoding.UTF8.GetBytes(""); // SAFE
        aes.Key = new byte[] { }; // SAFE
    }

    public void EmptyThenFixed()
    {
        string data = string.Empty;
        data = "Winter-2207!";
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }
}

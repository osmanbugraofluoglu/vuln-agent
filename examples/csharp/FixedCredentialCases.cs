using System;
using System.Data.SqlClient;
using System.Net;
using System.Security.Cryptography;
using System.Text;

/*
 * Sabit metnin parola argümanına (CWE-798) ve sabit baytların kripto anahtarına (CWE-321) gitmesi.
 * Etiket argümanın satırında.
 */
public class FixedCredentialCases
{
    private static readonly byte[] Fixed = { 0x10, 0x22, 0x37, 0x41 };
    private readonly byte[] loaded;

    public void ViaVariable()
    {
        string data;
        data = "Winter-2207!";
        var c = new NetworkCredential("svc", data, "corp"); // VULN CWE-798
    }

    public void ViaParameter()
    {
        Login("Summer-1177!");
    }

    private void Login(string data)
    {
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }

    public void ViaReturn()
    {
        string data = Pick();
        var c = new NetworkCredential("svc", data); // VULN CWE-798
    }

    private static string Pick()
    {
        return "Autumn-8812!";
    }

    public void ConnectionText()
    {
        string data = "Spring-5512!";
        var con = new SqlConnection("Data Source=db;User ID=" + "sa" + ";Password=" + data); // VULN CWE-798
        var other = new SqlConnection($"Data Source=db;Password={data};Encrypt=true"); // VULN CWE-798
    }

    public void ConsolePassword()
    {
        string data = "";
        data = Console.ReadLine();
        var c = new NetworkCredential("svc", data); // SAFE
        var con = new SqlConnection("Data Source=db;Password=" + data); // SAFE
    }

    public void SafeParameter()
    {
        SafeLogin(Console.ReadLine());
    }

    private void SafeLogin(string data)
    {
        var c = new NetworkCredential("svc", data); // SAFE
    }

    public void KeyArgument(Aes aes, byte[] iv)
    {
        string data = "0123456789abcdef";
        byte[] bytes = Encoding.UTF8.GetBytes(data);
        var e = aes.CreateEncryptor(bytes, iv); // VULN CWE-321
    }

    public void KeyProperty(Aes aes)
    {
        aes.Key = Encoding.ASCII.GetBytes("0123456789abcdef"); // VULN CWE-321
    }

    public void KeyField()
    {
        var mac = new HMACSHA256(Fixed); // VULN CWE-321
    }

    public void KeyLoaded(Aes aes, byte[] iv)
    {
        aes.Key = loaded; // SAFE
        var e = aes.CreateEncryptor(aes.Key, iv); // SAFE
    }

    public void KeyRandom(Aes aes)
    {
        byte[] bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        aes.Key = bytes; // SAFE
    }

    public void KeyFromEnvironment(Aes aes)
    {
        string data = Environment.GetEnvironmentVariable("APP_KEY");
        aes.Key = Convert.FromBase64String(data); // SAFE
    }

    public void NotCrypto(Entry entry)
    {
        entry.Key = "name"; // SAFE
    }
}

public class Entry
{
    public string Key { get; set; }
}

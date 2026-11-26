using System;
using System.Data.SqlClient;
using System.Net;

/*
 * Kodda gömülü şifre / anahtar / token (CWE-798) örnekleri. Etiket, sabit metnin yazıldığı
 * satırdadır. Her VULN'ün yanında ona benzeyen bir SAFE ikizi var.
 */
public class SecretCases
{
    private const string DbPassword = "Sup3rS3cret!"; // VULN CWE-798
    private static readonly string DbPasswordFromEnv = Environment.GetEnvironmentVariable("DB_PASSWORD"); // SAFE

    private static readonly string ApiKey = "sk_live_51HxQ2abcdEFGH"; // VULN CWE-798
    private const string ApiKeyHeaderName = "X-Api-Key"; // SAFE

    public string ClientSecret { get; set; } = "c1i3nt-s3cr3t-value"; // VULN CWE-798
    public string ClientSecretFromConfig { get; set; } = string.Empty; // SAFE

    // Şifre bağlantı metninin içinde
    public SqlConnection OpenArchive()
    {
        return new SqlConnection("Server=db;Database=archive;User Id=sa;Password=P@ssw0rd;"); // VULN CWE-798
    }

    public SqlConnection OpenArchiveIntegrated()
    {
        return new SqlConnection("Server=db;Database=archive;Integrated Security=true;"); // SAFE
    }

    public NetworkCredential ServiceCredential()
    {
        return new NetworkCredential("svc", "Winter2024!"); // VULN CWE-798
    }

    public NetworkCredential ServiceCredentialSafe(string user, string pass)
    {
        return new NetworkCredential(user, pass); // SAFE
    }

    // Gelen şifre sabit bir metinle karşılaştırılıyor (arka kapı)
    public bool IsMaintenanceLogin(string password)
    {
        return password == "letmein"; // VULN CWE-798
    }

    public bool IsMaintenanceLoginSafe(string password)
    {
        return password == string.Empty; // SAFE
    }

    public string SigningKey()
    {
        var signingSecret = "hmac-signing-secret-01"; // VULN CWE-798
        return signingSecret;
    }

    public string SigningKeySafe()
    {
        var signingSecret = Environment.GetEnvironmentVariable("SIGNING_SECRET"); // SAFE
        return signingSecret;
    }
}

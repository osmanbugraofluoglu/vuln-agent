using System;
using System.Security.Cryptography;

/*
 * Güvenlik bağlamında tahmin edilebilir rastgele sayı (CWE-330) örnekleri: belirteç, şifre,
 * anahtar, tek kullanımlık kod System.Random ile üretiliyor. Etiket, rastgele değerin üretildiği
 * satırdadır. SAFE ikizler RandomNumberGenerator kullanıyor ya da rastgelelik güvenlikle
 * ilgisiz.
 */
public class RandomCases
{
    private static readonly Random Rng = new Random();

    public string NewResetToken()
    {
        var bytes = new byte[16];
        Rng.NextBytes(bytes); // VULN CWE-330
        return Convert.ToHexString(bytes);
    }

    public string NewResetTokenSafe()
    {
        var bytes = RandomNumberGenerator.GetBytes(16); // SAFE
        return Convert.ToHexString(bytes);
    }

    public int OtpCode()
    {
        return Random.Shared.Next(100000, 1000000); // VULN CWE-330
    }

    public int OtpCodeSafe()
    {
        return RandomNumberGenerator.GetInt32(100000, 1000000); // SAFE
    }

    public string CreateClient()
    {
        var random = new Random();
        var apiKey = random.NextInt64().ToString("x"); // VULN CWE-330
        return apiKey;
    }

    public string TemporaryPassword()
    {
        var generator = new Random();
        var chars = new char[10];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)('a' + generator.Next(26)); // VULN CWE-330
        }
        return new string(chars);
    }

    // Güvenlikle ilgisiz rastgelelik: bulgu değil
    public int PickTipIndex(int count)
    {
        return Rng.Next(count); // SAFE
    }

    public double RetryJitterMilliseconds()
    {
        return Rng.NextDouble() * 50; // SAFE
    }
}

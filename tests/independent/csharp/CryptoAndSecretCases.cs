using System;
using System.Security.Cryptography;
using System.Text;

namespace Bench.Security
{
    public class CryptoAndSecretCases
    {
        private const string ConnectionString = "Server=db.local;Database=app;User Id=sa;Password=MySecretPassword2026!;"; // VULN CWE-798

        public string GetConnectionStringSafe()
        {
            return Environment.GetEnvironmentVariable("APP_CONN_STR") ?? ""; // SAFE
        }

        public bool VerifyApiKeyUnsafe(string key)
        {
            return key == "hardcoded-api-key-12345"; // VULN CWE-798
        }

        public bool VerifyApiKeySafe(string key)
        {
            string expected = Environment.GetEnvironmentVariable("API_KEY"); // SAFE
            return !string.IsNullOrEmpty(expected) && key == expected;
        }

        public byte[] HashMd5Unsafe(string text)
        {
            using var md5 = MD5.Create(); // VULN CWE-328
            return md5.ComputeHash(Encoding.UTF8.GetBytes(text));
        }

        public byte[] HashSha1Unsafe(string text)
        {
            using var sha1 = SHA1.Create(); // VULN CWE-328
            return sha1.ComputeHash(Encoding.UTF8.GetBytes(text));
        }

        public byte[] HashSha256Safe(string text)
        {
            using var sha256 = SHA256.Create(); // SAFE
            return sha256.ComputeHash(Encoding.UTF8.GetBytes(text));
        }

        public byte[] EncryptDesUnsafe(byte[] plain)
        {
            using var des = DES.Create(); // VULN CWE-327
            using var enc = des.CreateEncryptor();
            return enc.TransformFinalBlock(plain, 0, plain.Length);
        }

        public byte[] EncryptAesEcbUnsafe(byte[] plain)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB; // VULN CWE-327
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(plain, 0, plain.Length);
        }

        public byte[] EncryptAesCbcSafe(byte[] plain)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC; // SAFE
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(plain, 0, plain.Length);
        }

        public int GenerateOtpUnsafe()
        {
            var rng = new Random();
            return rng.Next(100000, 999999); // VULN CWE-330
        }

        public int GenerateOtpSafe()
        {
            return RandomNumberGenerator.GetInt32(100000, 999999); // SAFE
        }
    }
}

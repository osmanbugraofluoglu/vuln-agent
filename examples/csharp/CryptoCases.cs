using System.Security.Cryptography;

/*
 * Zayıf özet (CWE-328: MD5, SHA-1) ve zayıf şifreleme (CWE-327: DES, 3DES, RC2, ECB kipi)
 * örnekleri. Etiket, algoritmanın seçildiği satırdadır. Her VULN'ün yanında güçlü
 * algoritmalı bir SAFE ikizi var.
 */
public class CryptoCases
{
    public byte[] Fingerprint(byte[] data)
    {
        using var md5 = MD5.Create(); // VULN CWE-328
        return md5.ComputeHash(data);
    }

    public byte[] FingerprintSafe(byte[] data)
    {
        using var sha = SHA256.Create(); // SAFE
        return sha.ComputeHash(data);
    }

    public byte[] LegacyChecksum(byte[] data)
    {
        return SHA1.HashData(data); // VULN CWE-328
    }

    public byte[] LegacyChecksumSafe(byte[] data)
    {
        return SHA256.HashData(data); // SAFE
    }

    public HashAlgorithm NamedDigest()
    {
        return HashAlgorithm.Create("MD5"); // VULN CWE-328
    }

    public HashAlgorithm NamedDigestSafe()
    {
        return HashAlgorithm.Create("SHA512"); // SAFE
    }

    public HashAlgorithm ProviderDigest()
    {
        return new SHA1CryptoServiceProvider(); // VULN CWE-328
    }

    public SymmetricAlgorithm DesAlgorithm()
    {
        return DES.Create(); // VULN CWE-327
    }

    public SymmetricAlgorithm TripleDesAlgorithm()
    {
        return new TripleDESCryptoServiceProvider(); // VULN CWE-327
    }

    public SymmetricAlgorithm Rc2Algorithm()
    {
        return RC2.Create(); // VULN CWE-327
    }

    public SymmetricAlgorithm AesAlgorithm()
    {
        return Aes.Create(); // SAFE
    }

    public SymmetricAlgorithm AesEcb()
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.ECB; // VULN CWE-327
        return aes;
    }

    public SymmetricAlgorithm AesCbc()
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC; // SAFE
        return aes;
    }

    public byte[] EcbOneShot(Aes aes, byte[] data)
    {
        return aes.EncryptEcb(data, PaddingMode.PKCS7); // VULN CWE-327
    }

    public byte[] CbcOneShot(Aes aes, byte[] data, byte[] iv)
    {
        return aes.EncryptCbc(data, iv, PaddingMode.PKCS7); // SAFE
    }
}

/*
 * Sır adlı değerin sabit metinle karşılaştırılması (CWE-798, arka kapı, C#). Sadece "key" adlı
 * değer sabit bir anahtara benziyorsa bulgu.
 */
public class SecretCompareCases
{
    public bool CmpPassword(string password)
    {
        return password == "Winter-2031-open"; // VULN CWE-798
    }

    public bool CmpKey(string key)
    {
        return key == "k9-2207-master"; // VULN CWE-798
    }

    public bool CmpPattern(string token)
    {
        return token is "tkn-4411-admin"; // VULN CWE-798
    }

    public bool CmpMapKey(string key)
    {
        return key == "username"; // SAFE
    }

    public bool CmpSymbol(string token)
    {
        return token is "=>"; // SAFE
    }

    public bool CmpStored(string password, string stored)
    {
        return password == stored; // SAFE
    }
}

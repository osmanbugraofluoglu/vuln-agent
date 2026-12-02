import java.util.Objects;

/*
 * Sır adlı değerin sabit metinle karşılaştırılması (CWE-798, arka kapı). Sadece "key" adlı değer
 * map anahtarı da olabilir: sabit bir anahtara benziyorsa bulgu. SAFE ikizler boş / kısa simge /
 * alan adı karşılaştırması ya da değişkenle karşılaştırma.
 */
public class SecretCompareCases {

    public boolean cmpEquals(String password) {
        return password.equals("Winter-2031-open"); // VULN CWE-798
    }

    public boolean cmpReversed(String apiKey) {
        return "ak-77310-prod".equals(apiKey); // VULN CWE-798
    }

    public boolean cmpObjects(String token) {
        return Objects.equals(token, "tkn-4411-admin"); // VULN CWE-798
    }

    public boolean cmpIdentity(String secret) {
        return secret == "s3cr3t-backdoor"; // VULN CWE-798
    }

    public boolean cmpPlainKey(String key) {
        return key.equals("k9-2207-master"); // VULN CWE-798
    }

    public boolean cmpMapKey(String key) {
        return key.equals("username"); // SAFE
    }

    public boolean cmpEmpty(String password) {
        return password.equals(""); // SAFE
    }

    public boolean cmpSymbol(String token) {
        return token.equals("=>"); // SAFE
    }

    public boolean cmpStored(String password, String stored) {
        return password.equals(stored); // SAFE
    }
}

import java.security.SecureRandom;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;

/*
 * Güvenlik bağlamında tahmin edilebilir rastgele sayı (CWE-330) örnekleri: belirteç, şifre,
 * tuz, tek kullanımlık kod java.util.Random / Math.random / ThreadLocalRandom ile üretiliyor.
 * Etiket, rastgele değerin üretildiği satırdadır. SAFE ikizler SecureRandom kullanıyor ya da
 * rastgelelik güvenlikle ilgisiz (ipucu / renk seçimi).
 */
public class RandomCases {

    private static final Random RND = new Random();
    private static final SecureRandom SECURE = new SecureRandom();

    public String newResetToken() {
        return Long.toHexString(RND.nextLong()); // VULN CWE-330
    }

    public String newResetTokenSafe() {
        return Long.toHexString(SECURE.nextLong()); // SAFE
    }

    public int otpCode() {
        Random r = new Random();
        return 100000 + r.nextInt(900000); // VULN CWE-330
    }

    public int otpCodeSafe() {
        return 100000 + SECURE.nextInt(900000); // SAFE
    }

    public byte[] makeSalt() {
        byte[] salt = new byte[16];
        new Random().nextBytes(salt); // VULN CWE-330
        return salt;
    }

    public byte[] makeSaltSafe() {
        byte[] salt = new byte[16];
        SECURE.nextBytes(salt); // SAFE
        return salt;
    }

    public String temporaryPassword() {
        String password = Long.toString((long) (Math.random() * 1e12)); // VULN CWE-330
        return password;
    }

    public String newSessionId() {
        return Integer.toHexString(ThreadLocalRandom.current().nextInt()); // VULN CWE-330
    }

    // Güvenlikle ilgisiz rastgelelik: bulgu değil
    public String pickTip(List<String> tips) {
        return tips.get(RND.nextInt(tips.size())); // SAFE
    }

    public int pickColorIndex(int colors) {
        return ThreadLocalRandom.current().nextInt(colors); // SAFE
    }
}

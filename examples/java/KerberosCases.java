import java.net.PasswordAuthentication;
import javax.security.auth.kerberos.KerberosKey;
import javax.security.auth.kerberos.KerberosPrincipal;

/*
 * Sabit parola: KerberosKey ve PasswordAuthentication (CWE-798).
 */
public class KerberosCases {

    public void kerberos(KerberosPrincipal principal) {
        String data = "Winter-2207!";
        new KerberosKey(principal, data.toCharArray(), null); // VULN CWE-798
        new KerberosKey(principal, "Summer-2207!".toCharArray(), "AES128"); // VULN CWE-798
    }

    public void kerberosInput(KerberosPrincipal principal) {
        String data = System.getenv("KRB_PW");
        new KerberosKey(principal, data.toCharArray(), null); // SAFE
    }

    public void authentication() {
        new PasswordAuthentication("svc", "Summer-2207!".toCharArray()); // VULN CWE-798
    }
}

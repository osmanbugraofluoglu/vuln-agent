import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Güvensiz rastgele (CWE-330), değerin gittiği yere göre: rastgele değer adı key / token /
 * session / rememberMe / auth / nonce / salt / otp içeren bir değişkene geçiyorsa ya da Cookie
 * değerine, session.setAttribute'a veya yanıt başlığına yazılıyorsa bulgu. Etiket, rastgele
 * değerin üretildiği satırdadır. Renk, oyun, simülasyon gibi kullanımlar ve SecureRandom
 * bulgu değil.
 */
public class RandomFlowCases {

    public void rememberMe(HttpServletRequest request, HttpServletResponse response) {
        double value = java.lang.Math.random(); // VULN CWE-330
        String rememberMeKey = Double.toString(value).substring(2);
        Cookie rememberMe = new Cookie("rememberMe", rememberMeKey); // VULN CWE-614
        response.addCookie(rememberMe);
    }

    public void sessionMarker(HttpServletRequest request) {
        int r = new java.util.Random().nextInt(); // VULN CWE-330
        request.getSession().setAttribute("marker", Integer.toString(r));
    }

    public void checkHeader(HttpServletResponse response) {
        long n = new java.util.Random().nextLong(); // VULN CWE-330
        response.setHeader("X-Request-Check", Long.toHexString(n));
    }

    public void rememberMeSafe(HttpServletRequest request, HttpServletResponse response) {
        byte[] bytes = new byte[16];
        new java.security.SecureRandom().nextBytes(bytes); // SAFE
        Cookie rememberMe = new Cookie("rememberMe", java.util.HexFormat.of().formatHex(bytes)); // VULN CWE-614
        response.addCookie(rememberMe);
    }

    public void tileColor(HttpServletResponse response) throws Exception {
        int color = new java.util.Random().nextInt(0xFFFFFF); // SAFE
        response.getWriter().println("#" + Integer.toHexString(color));
    }

    public int rollDice() {
        return new java.util.Random().nextInt(6) + 1; // SAFE
    }
}

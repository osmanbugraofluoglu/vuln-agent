import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Secure işareti olmayan çerez (CWE-614). Etiket çerezin oluşturulduğu satırda.
 */
public class CookieCases {

    public void missing(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // VULN CWE-614
        c.setPath("/");
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    public void disabled(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // VULN CWE-614
        c.setSecure(false);
        response.addCookie(c);
    }

    public void inline(HttpServletResponse response) {
        response.addCookie(new Cookie("theme", "dark")); // VULN CWE-614
    }

    public void qualified(HttpServletResponse response) {
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("theme", "dark"); // VULN CWE-614
        response.addCookie(c);
    }

    public void second(HttpServletResponse response) {
        Cookie c = new Cookie("a", "1"); // SAFE
        c.setSecure(true);
        response.addCookie(c);
        c = new Cookie("b", "2"); // VULN CWE-614
        response.addCookie(c);
    }

    public void tooLate(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // VULN CWE-614
        response.addCookie(c);
        c.setSecure(true);
    }

    public void enabled(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // SAFE
        c.setSecure(true);
        response.addCookie(c);
    }

    public void dynamic(HttpServletRequest request, HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // SAFE
        c.setSecure(request.isSecure());
        response.addCookie(c);
    }

    public void helper(HttpServletResponse response) {
        Cookie c = new Cookie("theme", "dark"); // SAFE
        harden(c);
        response.addCookie(c);
    }

    private void harden(Cookie c) {
        c.setSecure(true);
    }

    public Cookie notAdded() {
        Cookie c = new Cookie("theme", "dark"); // SAFE
        return c;
    }
}

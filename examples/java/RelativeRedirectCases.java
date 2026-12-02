import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * Açık yönlendirmede göreli yol koruması: hedef "/" ile başlıyor ve "//" ile başlamıyorsa adres
 * aynı sitede kalır. Korumanın yarısı, sonradan yeniden atama ya da çıkışsız koruma yetmez.
 */
public class RelativeRedirectCases {

    public void relPositive(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (next.startsWith("/") && !next.startsWith("//")) {
            response.sendRedirect(next); // SAFE
        }
    }

    public void relEarlyReturn(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (next == null || !next.startsWith("/") || next.startsWith("//")) {
            response.sendError(400);
            return;
        }
        response.sendRedirect(next); // SAFE
    }

    public void relTwoGuards(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!next.startsWith("/")) {
            throw new IllegalArgumentException("absolute");
        }
        if (next.startsWith("//")) {
            return;
        }
        response.sendRedirect(next); // SAFE
    }

    public void relTernary(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        String to = next.startsWith("/") && !next.startsWith("//") ? next : "/home";
        response.sendRedirect(to); // SAFE
    }

    // "//evil.example" geçer
    public void halfGuard(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!next.startsWith("/")) {
            return;
        }
        response.sendRedirect(next); // VULN CWE-601
    }

    // || ile: biri yeterli, koruma değil
    public void wrongOperator(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (next.startsWith("/") || !next.startsWith("//")) {
            response.sendRedirect(next); // VULN CWE-601
        }
    }

    // Hata yazılıyor ama dönülmüyor
    public void noExit(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!next.startsWith("/") || next.startsWith("//")) {
            response.setStatus(400);
        }
        response.sendRedirect(next); // VULN CWE-601
    }

    public void reassigned(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        if (!next.startsWith("/") || next.startsWith("//")) {
            return;
        }
        next = request.getParameter("other");
        response.sendRedirect(next); // VULN CWE-601
    }
}

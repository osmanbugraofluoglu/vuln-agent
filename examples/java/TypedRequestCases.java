import java.io.IOException;
import javax.servlet.ServletResponse;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/*
 * HttpServletResponse türündeki her değişken / alan hedeftir (adı response olmasa da).
 */
public class TypedRequestCases {

    private HttpServletResponse held;

    public void write(HttpServletRequest in, HttpServletResponse back) throws IOException {
        back.getWriter().println("<p>" + in.getParameter("name") + "</p>"); // VULN CWE-79
    }

    public void stream(HttpServletRequest in, ServletResponse back) throws IOException {
        back.getOutputStream().print("<p>" + in.getParameter("name") + "</p>"); // VULN CWE-79
    }

    public void redirect(HttpServletRequest in, HttpServletResponse back) throws IOException {
        back.sendRedirect(in.getParameter("next")); // VULN CWE-601
    }

    public void field(HttpServletRequest in) throws IOException {
        this.held.sendRedirect(in.getParameter("next")); // VULN CWE-601
    }

    public void cookie(HttpServletResponse back) {
        Cookie c = new Cookie("a", "b"); // VULN CWE-614
        back.addCookie(c);
    }

    public void constant(HttpServletResponse back) throws IOException {
        back.getWriter().println("<p>ok</p>"); // SAFE
        back.sendRedirect("/home"); // SAFE
    }

    public void other(HttpServletRequest in, FakeBack back) {
        back.sendRedirect(in.getParameter("next")); // SAFE
    }
}

class FakeBack {
    void sendRedirect(String s) {
        System.out.println(s);
    }
}

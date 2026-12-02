using System;
using System.Data.SqlClient;
using System.Web;

/*
 * Yanıt / istek nesnesi adıyla değil türüyle tanınır: HttpResponse(Base) türündeki her değişken
 * Response gibi hedef, HttpRequest(Base) türündeki her değişken Request gibi kaynak.
 */
public class TypedRequestCases
{
    private HttpRequest kept;

    public void Write(HttpRequest rq, HttpResponse rs)
    {
        rs.Write("<p>" + rq.QueryString["name"] + "</p>"); // VULN CWE-79
    }

    public void WriteBase(HttpRequestBase rq, HttpResponseBase rs)
    {
        rs.Write("<p>" + rq.Params["name"] + "</p>"); // VULN CWE-79
    }

    public void ParamsGet(HttpRequest rq, HttpResponse rs)
    {
        string data = rq.Params.Get("name");
        if (data != null)
        {
            rs.Write("<p>" + data + "</p>"); // VULN CWE-79
        }
    }

    public void FormGet(HttpRequest rq, HttpResponse rs)
    {
        rs.Redirect(rq.Form["next"]); // VULN CWE-601
    }

    public void CookieValue(HttpRequest rq, HttpResponse rs)
    {
        HttpCookie c = rq.Cookies["id"];
        if (c != null)
        {
            rs.Write("<p>" + c.Value + "</p>"); // VULN CWE-79
        }
    }

    public void CookieList(HttpRequest rq, HttpResponse rs)
    {
        HttpCookieCollection all = rq.Cookies;
        rs.Write("<p>" + all[0].Value + "</p>"); // VULN CWE-79
    }

    public void Field()
    {
        var cmd = new SqlCommand("SELECT a FROM t WHERE n = '" + kept.QueryString["n"] + "'"); // VULN CWE-89
    }

    public void RequestGet(System.Data.SqlClient.SqlConnection con)
    {
        string n = HttpContext.Current.Request.QueryString.Get("n");
        var cmd = new SqlCommand("SELECT a FROM t WHERE n = '" + n + "'", con); // VULN CWE-89
    }

    public void PlainCookie(HttpResponse rs)
    {
        HttpCookie c = new HttpCookie("a", "b"); // VULN CWE-614
        rs.Cookies.Add(c);
    }

    public void Encoded(HttpRequest rq, HttpResponse rs)
    {
        rs.Write("<p>" + HttpUtility.HtmlEncode(rq.QueryString["name"]) + "</p>"); // SAFE
    }

    public void Number(HttpRequest rq, HttpResponse rs)
    {
        int n = int.Parse(rq.QueryString["n"]);
        rs.Write("<p>" + n + "</p>"); // SAFE
    }

    public void Constant(HttpResponse rs)
    {
        rs.Write("<p>ok</p>"); // SAFE
        rs.Redirect("/home"); // SAFE
    }

    public void OtherWriter(HttpRequest rq, FakeSink rs)
    {
        rs.Write("<p>" + rq.QueryString["name"] + "</p>"); // SAFE
    }

    public void OtherRequest(FakeBag rq, HttpResponse rs)
    {
        string data = "constant";
        if (rq.Params.Count > 0)
        {
            data = "other";
        }
        rs.Write("<p>" + data + "</p>"); // SAFE
    }
}

public class FakeSink
{
    public void Write(string s)
    {
        Console.WriteLine(s);
    }
}

public class FakeBag
{
    public System.Collections.Generic.List<string> Params { get; set; }
}

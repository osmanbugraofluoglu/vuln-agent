using System.DirectoryServices;
using System.DirectoryServices.Protocols;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

/*
 * LDAP enjeksiyonu (CWE-90) örnekleri: dışarıdan gelen değer LDAP arama filtresine kodlanmadan
 * ekleniyor. Etiket, filtrenin verildiği satırdadır (DirectorySearcher.Filter, new
 * DirectorySearcher(kök, filtre), new SearchRequest(dn, filtre, ..)). SAFE ikizler değeri
 * regex ile doğruluyor ya da kodluyor.
 */
public class LdapCases : ControllerBase
{
    private readonly DirectoryEntry _root = new DirectoryEntry("LDAP://dc=example,dc=com");

    [HttpGet("user")]
    public string FindUser([FromQuery] string user)
    {
        var searcher = new DirectorySearcher(_root);
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" + user + "))"; // VULN CWE-90
        return searcher.FindOne()?.Path;
    }

    [HttpGet("user-safe")]
    public string FindUserSafe([FromQuery] string user)
    {
        if (!Regex.IsMatch(user, "^[A-Za-z0-9._-]{1,64}$"))
        {
            return null;
        }
        var searcher = new DirectorySearcher(_root);
        searcher.Filter = "(&(objectClass=user)(sAMAccountName=" + user + "))"; // SAFE
        return searcher.FindOne()?.Path;
    }

    [HttpGet("group")]
    public string FindGroup([FromQuery] string group)
    {
        var searcher = new DirectorySearcher(_root, $"(cn={group})"); // VULN CWE-90
        return searcher.FindOne()?.Path;
    }

    [HttpGet("group-safe")]
    public string FindGroupSafe([FromQuery] string group)
    {
        var searcher = new DirectorySearcher(_root, $"(cn={EscapeLdapFilter(group)})"); // SAFE
        return searcher.FindOne()?.Path;
    }

    [HttpGet("member")]
    public SearchRequest FindMember()
    {
        return new SearchRequest("dc=example,dc=com", "(uid=" + Request.Query["uid"] + ")", // VULN CWE-90
                                 SearchScope.Subtree);
    }

    private static string EscapeLdapFilter(string value)
    {
        return value.Replace("\\", "\5c").Replace("*", "\2a").Replace("(", "\28")
                    .Replace(")", "\29").Replace("\0", "\00");
    }
}

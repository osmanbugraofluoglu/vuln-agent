using System.Collections.Generic;
using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;

/*
 * Koleksiyonlar (C#): dict.Add(k, kirli) / dict[k] = kirli -> dict[k] kirli; list.Add(kirli) ->
 * string.Join(.., list) kirli. SAFE ikizlerde koleksiyona sadece sabit değer giriyor.
 */
public class CollectionCases : ControllerBase
{
    [HttpGet("filter")]
    public void Filter([FromQuery] string q)
    {
        var filters = new Dictionary<string, string>();
        filters.Add("name", q);
        using var cmd = new SqlCommand("SELECT * FROM t WHERE n = '" + filters["name"] + "'"); // VULN CWE-89
    }

    [HttpGet("filter-safe")]
    public void FilterSafe([FromQuery] string q)
    {
        var filters = new Dictionary<string, string>();
        filters.Add("name", "fixed");
        using var cmd = new SqlCommand("SELECT * FROM t WHERE n = '" + filters["name"] + "'"); // SAFE
    }

    [HttpGet("ids")]
    public void Ids([FromQuery] string id)
    {
        var ids = new List<string>();
        ids.Add(id);
        using var cmd = new SqlCommand("SELECT * FROM t WHERE id IN (" + string.Join(",", ids) + ")"); // VULN CWE-89
    }
}

using System.Data.SqlClient;
using System.IO;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

/*
 * Dışarıdan gelen veri kaynakları (C#): Headers.TryGetValue(.., out v), istek gövdesini okuyan
 * StreamReader. SAFE ikizde aynı kaynak okunuyor ama hedefe sabit gidiyor.
 */
public class SourceCases : ControllerBase
{
    [HttpGet("tenant")]
    public void Tenant()
    {
        Request.Headers.TryGetValue("X-Tenant", out var tenant);
        using var cmd = new SqlCommand("SELECT * FROM t WHERE tenant = '" + tenant + "'"); // VULN CWE-89
    }

    [HttpGet("tenant-safe")]
    public void TenantSafe()
    {
        var present = Request.Headers.ContainsKey("X-Tenant");
        using var cmd = new SqlCommand("SELECT * FROM t WHERE flagged = " + (present ? "1" : "0")); // SAFE
    }

    [HttpPost("body")]
    public async Task Body()
    {
        using var reader = new StreamReader(Request.Body);
        var text = await reader.ReadToEndAsync();
        using var cmd = new SqlCommand("SELECT * FROM t WHERE v = '" + text + "'"); // VULN CWE-89
    }
}


using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Data;

namespace SecurityBenchmark;

[ApiController]
[Route("api/users")]
public class SqlInjectionCases : ControllerBase
{
    private readonly VulnerableUserService _vulnerable;
    private readonly SafeUserService _safe;

    public SqlInjectionCases(
        VulnerableUserService vulnerable,
        SafeUserService safe)
    {
        _vulnerable = vulnerable;
        _safe = safe;
    }

    // Direct SQL injection through string concatenation.
    [HttpGet("direct")]
    public IActionResult Direct()
    {
        string username = Request.Query["username"];
        string sql = "SELECT * FROM Users WHERE Username = '" + username + "'";
        return Ok(_vulnerable.ExecuteRaw(sql)); // VULN CWE-89
    }

    // SQL injection through C# string interpolation.
    [HttpGet("interpolation")]
    public IActionResult Interpolation([FromQuery] string username)
    {
        return Ok(_vulnerable.SearchInterpolated(username));
    }

    // SQL injection through String.Format.
    [HttpGet("format")]
    public IActionResult Format([FromQuery] string role)
    {
        return Ok(_vulnerable.SearchFormatted(role));
    }

    // SQL injection through StringBuilder.
    [HttpGet("builder")]
    public IActionResult Builder([FromQuery] string keyword)
    {
        return Ok(_vulnerable.SearchBuilt(keyword));
    }

    // Removing apostrophes is insufficient sanitization.
    [HttpGet("sanitize")]
    public IActionResult Sanitize([FromQuery] string username)
    {
        string cleaned = username.Replace("'", "");
        return Ok(_vulnerable.SearchUnsafelyCleaned(cleaned));
    }

    // Safe parameterized query.
    [HttpGet("safe")]
    public IActionResult Safe([FromQuery] string username)
    {
        return Ok(_safe.FindByUsername(username));
    }

    // Safe numeric input.
    [HttpGet("numeric")]
    public IActionResult Numeric([FromQuery] string id)
    {
        if (!int.TryParse(id, out int parsedId))
            return BadRequest();

        return Ok(_safe.FindById(parsedId));
    }

    // Safe dynamic sorting using a whitelist.
    [HttpGet("sort")]
    public IActionResult Sort(
        [FromQuery] string field,
        [FromQuery] string direction)
    {
        return Ok(_safe.FindSorted(field, direction));
    }
}

public class VulnerableUserService
{
    private readonly VulnerableUserRepository _repository;

    public VulnerableUserService(VulnerableUserRepository repository)
    {
        _repository = repository;
    }

    public DataTable ExecuteRaw(string sql)
    {
        return _repository.ExecuteRaw(sql);
    }

    public DataTable SearchInterpolated(string username)
    {
        return _repository.SearchInterpolated(username);
    }

    public DataTable SearchFormatted(string role)
    {
        return _repository.SearchFormatted(role);
    }

    public DataTable SearchBuilt(string keyword)
    {
        return _repository.SearchBuilt(keyword);
    }

    public DataTable SearchUnsafelyCleaned(string username)
    {
        return _repository.SearchUnsafelyCleaned(username);
    }
}

public class VulnerableUserRepository
{
    private readonly string _connectionString;

    public VulnerableUserRepository(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("Default")!;
    }

    public DataTable ExecuteRaw(string sql)
    {
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(sql, connection); // VULN CWE-89
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable SearchInterpolated(string username)
    {
        using var connection = new SqlConnection(_connectionString);
        using var command = connection.CreateCommand();
        command.CommandText = $"SELECT * FROM Users WHERE Username = '{username}'"; // VULN CWE-89
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable SearchFormatted(string role)
    {
        string sql = string.Format(
            "SELECT * FROM Users WHERE Role = '{0}'", role);
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(sql, connection); // VULN CWE-89
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable SearchBuilt(string keyword)
    {
        var builder = new System.Text.StringBuilder(
            "SELECT * FROM Users WHERE Username LIKE '%");
        builder.Append(keyword);
        builder.Append("%'");
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(builder.ToString(), connection); // VULN CWE-89
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable SearchUnsafelyCleaned(string username)
    {
        string sql = "SELECT * FROM Users WHERE Username = '" + username + "'";
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(sql, connection); // VULN CWE-89
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }
}

public class SafeUserService
{
    private readonly SafeUserRepository _repository;

    public SafeUserService(SafeUserRepository repository)
    {
        _repository = repository;
    }

    public DataTable FindByUsername(string username)
    {
        return _repository.FindByUsername(username);
    }

    public DataTable FindById(int id)
    {
        return _repository.FindById(id);
    }

    public DataTable FindSorted(string field, string direction)
    {
        return _repository.FindSorted(field, direction);
    }
}

public class SafeUserRepository
{
    private readonly string _connectionString;

    public SafeUserRepository(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("Default")!;
    }

    public DataTable FindByUsername(string username)
    {
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(
            "SELECT * FROM Users WHERE Username = @username", connection);
        command.Parameters.Add("@username", SqlDbType.NVarChar, 100).Value = username; // SAFE
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable FindById(int id)
    {
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(
            "SELECT * FROM Users WHERE Id = @id", connection);
        command.Parameters.Add("@id", SqlDbType.Int).Value = id; // SAFE
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }

    public DataTable FindSorted(string field, string direction)
    {
        var allowedFields = new HashSet<string>
        {
            "Id", "Username", "Role"
        };

        string safeField = allowedFields.Contains(field) ? field : "Id";
        string safeDirection = direction.Equals(
            "DESC", StringComparison.OrdinalIgnoreCase) ? "DESC" : "ASC";

        string sql = "SELECT * FROM Users ORDER BY " + safeField + " " + safeDirection;
        using var connection = new SqlConnection(_connectionString);
        using var command = new SqlCommand(sql, connection); // SAFE
        connection.Open();
        using var reader = command.ExecuteReader();
        var table = new DataTable();
        table.Load(reader);
        return table;
    }
}

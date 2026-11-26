using System.Data;
using Dapper;
using Microsoft.AspNetCore.Mvc;

/*
 * Hedefler (C#): Dapper connection.Query / Execute / QueryFirstOrDefault (ilk argüman SQL). SAFE
 * ikiz @parametre kullanıyor.
 */
public class SinkCases : ControllerBase
{
    private readonly IDbConnection _connection;

    public SinkCases(IDbConnection connection)
    {
        _connection = connection;
    }

    [HttpGet("users")]
    public object Users([FromQuery] string name)
    {
        return _connection.Query<string>("SELECT name FROM users WHERE name = '" + name + "'"); // VULN CWE-89
    }

    [HttpGet("users-safe")]
    public object UsersSafe([FromQuery] string name)
    {
        return _connection.Query<string>("SELECT name FROM users WHERE name = @name", new { name }); // SAFE
    }

    [HttpPost("bio")]
    public int Bio([FromForm] string bio)
    {
        return _connection.Execute($"UPDATE users SET bio = '{bio}'"); // VULN CWE-89
    }
}

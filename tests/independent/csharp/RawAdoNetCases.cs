using Microsoft.AspNetCore.Mvc;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;

namespace SecurityBenchmark;

[ApiController]
[Route("api/raw-ado")]
public class RawAdoNetCases : ControllerBase
{
    private readonly RawAdoNetService _service;

    public RawAdoNetCases(RawAdoNetService service)
    {
        _service = service;
    }

    // --- DIRECT FLOW CASES ---
    // Direct SQL Injection in a single controller method using Request.Query
    [HttpGet("Search")]
    public void SearchDirect()
    {
        string keyword = Request.Query["keyword"];
        SqlConnection conn = new SqlConnection();
        SqlCommand cmd = new SqlCommand("SELECT * FROM Data WHERE Key = " + keyword, conn); // VULN CWE-89
        // cmd.ExecuteReader(); (Bağlantı simülasyonu)
    }

    // Safe direct SQL with integer parsing
    [HttpGet("SearchSafe")]
    public void SearchDirectSafe()
    {
        string keyword = Request.Query["keyword"];
        if (int.TryParse(keyword, out int safeId))
        {
            SqlConnection conn = new SqlConnection();
            SqlCommand cmd = new SqlCommand("SELECT * FROM Data WHERE Key = " + safeId, conn); // SAFE
            // cmd.ExecuteReader(); (Bağlantı simülasyonu)
        }
    }

    // Reflects input causing Cross Site Scripting
    [HttpGet("Feedback")]
    public IActionResult Feedback([FromQuery] string msg)
    {
        return Content("<div>" + msg + "</div>", "text/html"); // VULN CWE-79
    }

    // Safe reflection using HTML encoding
    [HttpGet("FeedbackSafe")]
    public IActionResult FeedbackSafe([FromQuery] string msg)
    {
        string safeMsg = System.Net.WebUtility.HtmlEncode(msg);
        return Content("<div>" + safeMsg + "</div>", "text/html"); // SAFE
    }

    // --- MULTI-HOP CASES ---
    [HttpGet("Item")]
    public void GetItemData([FromQuery] string id)
    {
        _service.FetchItem(id);
    }

    [HttpGet("ItemSafe")]
    public void GetItemDataSafe([FromQuery] string id)
    {
        _service.FetchItemSafe(id);
    }

    [HttpGet("User")]
    public void GetUserData([FromQuery] string name)
    {
        _service.FetchUser(name);
    }

    [HttpGet("Users")]
    public void GetUsersData([FromQuery] string sort)
    {
        _service.FetchUsersSortedSafe(sort);
    }

    [HttpGet("Exec")]
    public void ExecCommand([FromQuery] string args)
    {
        _service.RunCommand(args);
    }

    [HttpGet("ExecSafe")]
    public void ExecCommandSafe([FromQuery] string args)
    {
        _service.RunCommandSafe(args);
    }

    [HttpGet("Read")]
    public IActionResult ReadDoc()
    {
        string file = Request.Query["file"];
        return Ok(_service.GetFileContent(file));
    }

    [HttpGet("ReadSafe")]
    public IActionResult ReadDocSafe()
    {
        string file = Request.Query["file"];
        return Ok(_service.GetFileContentSafe(file));
    }
}


public class RawAdoNetService
{
    private readonly RawAdoNetRepository _repository;

    public RawAdoNetService(RawAdoNetRepository repository)
    {
        _repository = repository;
    }

    public void FetchItem(string id) { _repository.GetItem(id); }
    public void FetchItemSafe(string id) { _repository.GetItemSafe(id); }
    public void FetchUser(string username) { _repository.GetUserByUsername(username); }
    public void FetchUsersSortedSafe(string sort) { _repository.GetUsersSortedSafe(sort); }
    public void RunCommand(string args) { _repository.ExecuteSysCommand(args); }
    public void RunCommandSafe(string args) { _repository.ExecuteSysCommandSafe(args); }
    public string GetFileContent(string path) { return _repository.GetFileContent(path); }
    public string GetFileContentSafe(string path) { return _repository.GetFileContentSafe(path); }
}


public class RawAdoNetRepository
{
    private SqlConnection _connection;

    public RawAdoNetRepository(SqlConnection connection)
    {
        _connection = connection;
    }

    // Executes SQL using string interpolation
    public void GetItem(string id)
    {
        SqlCommand cmd = new SqlCommand($"SELECT * FROM Items WHERE Id = {id}", _connection); // VULN CWE-89
        // cmd.ExecuteReader(); (Bağlantı simülasyonu)
    }

    // Safe SQL execution with parameterized query
    public void GetItemSafe(string id)
    {
        SqlCommand cmd = new SqlCommand("SELECT * FROM Items WHERE Id = @id", _connection); // SAFE
        cmd.Parameters.AddWithValue("@id", id);
        // cmd.ExecuteReader(); (Bağlantı simülasyonu)
    }

    // Insufficiently sanitized SQL command text property
    public void GetUserByUsername(string username)
    {
        string cleanUser = username.Replace("'", "");
        SqlCommand cmd = new SqlCommand();
        cmd.Connection = _connection;
        cmd.CommandText = "SELECT * FROM Users WHERE Username = '" + cleanUser + "'"; // VULN CWE-89
        // cmd.ExecuteReader(); (Bağlantı simülasyonu)
    }

    // Safe execution using whitelisted ORDER BY clause
    public void GetUsersSortedSafe(string sortColumn)
    {
        string safeColumn = sortColumn == "Name" ? "Name" : "Id";
        SqlCommand cmd = new SqlCommand($"SELECT * FROM Users ORDER BY {safeColumn}", _connection); // SAFE
        // cmd.ExecuteReader(); (Bağlantı simülasyonu)
    }

    // Command execution using process start
    public void ExecuteSysCommand(string args)
    {
        Process.Start("cmd.exe", "/c " + args); // VULN CWE-78
    }

    // Safe command execution with Regex validation (keeps data flow)
    public void ExecuteSysCommandSafe(string args)
    {
        string safeArgs = Regex.IsMatch(args, @"^[a-zA-Z0-9_\-\.]+$") ? args : "dir";
        Process.Start("cmd.exe", "/c " + safeArgs); // SAFE
    }

    // Performs path traversal file read
    public string GetFileContent(string path)
    {
        string fullPath = "/var/data/" + path;
        return File.ReadAllText(fullPath); // VULN CWE-22
    }

    // Performs safe file read using whitelisting (keeps data flow)
    public string GetFileContentSafe(string path)
    {
        string safePath = (path == "report.txt" || path == "summary.txt") ? path : "default.txt";
        return File.ReadAllText("/var/data/" + safePath); // SAFE
    }
}

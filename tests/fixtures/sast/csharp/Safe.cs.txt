// The safe form of each flaw: no rule may report any line. The marks say what each covers.
using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dapper;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.Data.SqlClient;
using Newtonsoft.Json;

[ApiController]
public class SafeController : ControllerBase
{
    private static readonly HashSet<string> Hosts = new() { "api.example.com" };
    private static readonly HashSet<string> Orders = new() { "asc", "desc" };
    private readonly HttpClient _client = new HttpClient();
    private readonly string _baseUrl;

    [HttpGet("users")]
    public IActionResult Users([FromQuery] string name, [FromQuery] int limit, string order)
    {
        var command = new SqlCommand("SELECT * FROM users WHERE name = @name", connection); // SAFE sql-injection
        command.Parameters.AddWithValue("@name", name);
        context.Users.FromSqlInterpolated($"SELECT * FROM users WHERE name = {name}"); // SAFE sql-injection
        connection.Query<User>("SELECT * FROM users WHERE name = @name", new { name }); // SAFE sql-injection
        command.CommandText = $"SELECT TOP {limit} * FROM users"; // SAFE sql-injection
        command.CommandText = "SELECT * FROM users WHERE id = " + int.Parse(Request.Query["id"]); // SAFE sql-injection
        if (!Orders.Contains(order))
        {
            return BadRequest();
        }
        command.CommandText = "SELECT * FROM users ORDER BY name " + order; // SAFE sql-injection
        return Ok();
    }

    [HttpPost]
    public IActionResult Convert(string file)
    {
        var info = new ProcessStartInfo("convert"); // SAFE command-injection
        info.ArgumentList.Add(file); // SAFE command-injection
        Process.Start(info); // SAFE command-injection
        return Ok();
    }

    [HttpPost("calc")]
    public async Task<IActionResult> Calc([FromBody] string expression)
    {
        await CSharpScript.EvaluateAsync("1 + 1"); // SAFE code-injection
        return Ok(double.Parse(expression)); // SAFE code-injection
    }

    [HttpPost("load")]
    public async Task<IActionResult> Load([FromForm] string state)
    {
        await JsonSerializer.DeserializeAsync<Order>(Request.Body); // SAFE unsafe-deserialization
        return Ok(JsonConvert.DeserializeObject<Order>(state)); // SAFE unsafe-deserialization
    }

    [HttpGet("files/{name}")]
    public async Task<IActionResult> Files(string name)
    {
        System.IO.File.ReadAllText(Path.Combine("/srv/files", Path.GetFileName(name))); // SAFE path-traversal
        await new StreamReader(Request.Body).ReadToEndAsync(); // SAFE path-traversal
        var target = Path.GetFullPath(Path.Combine("/srv/files", name));
        if (!target.StartsWith("/srv/files/"))
        {
            return NotFound();
        }
        return PhysicalFile(target, "text/plain"); // SAFE path-traversal
    }

    [HttpGet("fetch")]
    public async Task<IActionResult> Fetch(string name, string url)
    {
        await _client.GetAsync($"https://api.example.com/users/{name}"); // SAFE ssrf
        await _client.GetAsync("https://api.example.com/users/" + name); // SAFE ssrf
        await _client.GetAsync($"{_baseUrl}/users/{name}"); // SAFE ssrf
        var target = new Uri(url);
        if (!Hosts.Contains(target.Host))
        {
            return BadRequest();
        }
        return Ok(await _client.GetStringAsync(target)); // SAFE ssrf
    }

    public void Verified()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => errors == SslPolicyErrors.None; // SAFE tls-verification-off
    }

    public string Store(string password, byte[] body, User user)
    {
        SHA1.HashData(body); // SAFE weak-password-hash
        SHA256.HashData(Encoding.UTF8.GetBytes(password)); // SAFE weak-password-hash
        return new PasswordHasher<User>().HashPassword(user, password); // SAFE weak-password-hash
    }

    [HttpPost("uploads/{name}")]
    public async Task<IActionResult> Upload(string name, IFormFile report)
    {
        using var reader = new StreamReader(report.OpenReadStream()); // SAFE path-traversal
        await _client.GetAsync($"/users/{name}"); // SAFE ssrf
        return Ok(await _client.GetAsync(_options.Url + "/users/" + name)); // SAFE ssrf
    }
}

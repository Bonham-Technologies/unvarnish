// Deliberately flawed: every line marked as a flaw must be reported by the named rule.
using System.Diagnostics;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.Data.SqlClient;
using Newtonsoft.Json;

[ApiController]
public class FlawsController : ControllerBase
{
    private readonly HttpClient _client = new HttpClient();

    [HttpGet("users")]
    public IActionResult Users([FromQuery] string name)
    {
        var command = new SqlCommand("SELECT * FROM users WHERE name = '" + name + "'", connection); // FLAW sql-injection
        command.CommandText = $"SELECT * FROM users WHERE id = {Request.Query["id"]}"; // FLAW sql-injection
        context.Users.FromSqlRaw("SELECT * FROM users ORDER BY " + Request.Form["sort"]); // FLAW sql-injection
        connection.Query<User>($"SELECT * FROM users WHERE name = '{name}'"); // FLAW sql-injection
        return Ok();
    }

    [HttpPost]
    public IActionResult Convert(string file)
    {
        Process.Start("cmd.exe", "/C convert " + file); // FLAW command-injection
        var info = new ProcessStartInfo { FileName = "convert", Arguments = file + " out.png" }; // FLAW command-injection
        info.Arguments = $"{file} out.png"; // FLAW command-injection
        Process.Start(file); // FLAW command-injection
        return Ok();
    }

    [HttpPost("upload")]
    public IActionResult Upload(IFormFile upload)
    {
        System.IO.File.Create("/srv/files/" + upload.FileName); // FLAW path-traversal
        return Ok();
    }

    [HttpPost("calc")]
    public async Task<IActionResult> Calc([FromBody] string expression)
    {
        await CSharpScript.EvaluateAsync(expression); // FLAW code-injection
        return Ok(await CSharpScript.EvaluateAsync<int>(expression)); // FLAW code-injection
    }

    [HttpPost("load")]
    public IActionResult Load([FromForm] string state)
    {
        var formatter = new BinaryFormatter();
        formatter.Deserialize(Request.Body); // FLAW unsafe-deserialization
        JsonConvert.DeserializeObject<Order>(state, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }); // FLAW unsafe-deserialization
        return Ok();
    }

    [HttpGet("files/{name}")]
    public IActionResult Files(string name)
    {
        System.IO.File.ReadAllText("/srv/files/" + name); // FLAW path-traversal
        new FileStream(Path.Combine("/srv/files", name), FileMode.Open); // FLAW path-traversal
        return PhysicalFile(Path.Combine("/srv/files", name), "text/plain"); // FLAW path-traversal
    }

    [HttpGet("fetch")]
    public async Task<IActionResult> Fetch(string url, string host)
    {
        await _client.GetAsync($"https://{host}/status"); // FLAW ssrf
        new HttpRequestMessage(HttpMethod.Get, url); // FLAW ssrf
        return Ok(await _client.GetStringAsync(url)); // FLAW ssrf
    }

    public void Unverified()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true; // FLAW tls-verification-off
        handler.ServerCertificateCustomValidationCallback =
            HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // FLAW tls-verification-off
        ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true; // FLAW tls-verification-off
        new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true }; // FLAW tls-verification-off
    }

    public byte[] Store(string password, string salt)
    {
        MD5.HashData(Encoding.UTF8.GetBytes(password)); // FLAW weak-password-hash
        using var sha1 = SHA1.Create();
        sha1.ComputeHash(Encoding.UTF8.GetBytes(salt + password)); // FLAW weak-password-hash
        return MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); // FLAW weak-password-hash
    }
}

public static class Endpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/report", (string name) => System.IO.File.ReadAllText("/srv/reports/" + name)); // FLAW path-traversal
    }
}

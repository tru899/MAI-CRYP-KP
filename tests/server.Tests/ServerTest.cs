using System.Net.Http.Json;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Npgsql;

namespace server.Tests;

public class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("TEST_POSTGRES")))
            Skip = "set TEST_POSTGRES to a test database connection string";
    }
}

internal static class ServerTest
{
    public static async Task<WebApplication> StartServer(NpgsqlDataSource database, string? data_directory = null)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        if (data_directory != null) builder.Configuration["DataDirectory"] = data_directory;
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        WebApplication app = builder.Build();
        await Registration.Map(app, database);
        await Sessions.Map(app, database);
        Files.Map(app, database);
        await app.StartAsync();
        return app;
    }

    public static async Task Register(HttpClient client, string login)
    {
        using HttpResponseMessage response = await client.PostAsJsonAsync("/register", new { login, password = "first" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    public static async Task<string> Login(HttpClient client, string login)
    {
        using HttpResponseMessage response = await client.PostAsJsonAsync("/login", new { login, password = "first" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        string session_token = body.RootElement.GetProperty("token").GetString()!;
        Assert.Equal(32, Convert.FromHexString(session_token).Length);
        return session_token;
    }

    public static async Task WithDatabase(Func<NpgsqlDataSource, Task> test)
    {
        string schema = $"server_test_{Guid.NewGuid():N}";
        NpgsqlConnectionStringBuilder settings = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("TEST_POSTGRES"));
        await using NpgsqlDataSource admin = NpgsqlDataSource.Create(settings.ConnectionString);
        await using NpgsqlCommand create = admin.CreateCommand($"CREATE SCHEMA {schema}");
        await create.ExecuteNonQueryAsync();
        try
        {
            settings.SearchPath = schema;
            await using NpgsqlDataSource database = NpgsqlDataSource.Create(settings.ConnectionString);
            await test(database);
        }
        finally
        {
            await using NpgsqlCommand drop = admin.CreateCommand($"DROP SCHEMA {schema} CASCADE");
            await drop.ExecuteNonQueryAsync();
        }
    }
}

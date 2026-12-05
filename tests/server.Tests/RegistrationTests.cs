using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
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

public class RegistrationTests
{
    private static async Task<WebApplication> StartServer(NpgsqlDataSource database)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        WebApplication app = builder.Build();
        await Registration.Map(app, database);
        await app.StartAsync();
        return app;
    }

    private static async Task<HttpStatusCode> Register(HttpClient client, string? login, string? password)
    {
        using HttpResponseMessage response = await client.PostAsJsonAsync("/register", new { login, password });
        return response.StatusCode;
    }

    [PostgresFact]
    public async Task Register_ValidatesAndPersistsUsers()
    {
        string schema = $"registration_test_{Guid.NewGuid():N}";
        NpgsqlConnectionStringBuilder settings = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("TEST_POSTGRES"));
        await using NpgsqlDataSource admin = NpgsqlDataSource.Create(settings.ConnectionString);
        await using NpgsqlCommand create = admin.CreateCommand($"CREATE SCHEMA {schema}");
        await create.ExecuteNonQueryAsync();
        try
        {
            settings.SearchPath = schema;
            await using NpgsqlDataSource database = NpgsqlDataSource.Create(settings.ConnectionString);
            await using (WebApplication app = await StartServer(database))
            {
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, null, "first"));
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, "  ", "first"));
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, "alice", null));
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, "alice", "  "));
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, new string('a', 257), "first"));
                Assert.Equal(HttpStatusCode.BadRequest, await Register(client, "a\0b", "first"));

                Task<HttpStatusCode> first = Register(client, "alice", "first");
                Task<HttpStatusCode> second = Register(client, "alice", "first");
                HttpStatusCode[] codes = await Task.WhenAll(first, second);
                Assert.Contains(HttpStatusCode.Created, codes);
                Assert.Contains(HttpStatusCode.Conflict, codes);
                Assert.Equal(HttpStatusCode.Created, await Register(client, "bob", "first"));
                await app.StopAsync();
            }

            await using (WebApplication app = await StartServer(database))
            {
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                Assert.Equal(HttpStatusCode.Conflict, await Register(client, "alice", "other"));
                await app.StopAsync();
            }

            await using NpgsqlCommand query = database.CreateCommand("SELECT password_salt, password_hash, iterations FROM users ORDER BY login");
            await using NpgsqlDataReader reader = await query.ExecuteReaderAsync();
            List<byte[]> salts = [], hashes = [];
            while (await reader.ReadAsync())
            {
                byte[] salt = reader.GetFieldValue<byte[]>(0);
                byte[] hash = reader.GetFieldValue<byte[]>(1);
                int iterations = reader.GetInt32(2);
                Assert.Equal(16, salt.Length);
                Assert.Equal(32, hash.Length);
                Assert.InRange(iterations, 600000, int.MaxValue);
                Assert.Equal(Rfc2898DeriveBytes.Pbkdf2("first", salt, iterations, HashAlgorithmName.SHA256, 32), hash);
                salts.Add(salt);
                hashes.Add(hash);
            }
            Assert.Equal(2, salts.Count);
            Assert.NotEqual(salts[0], salts[1]);
            Assert.NotEqual(hashes[0], hashes[1]);
        }
        finally
        {
            await using NpgsqlCommand drop = admin.CreateCommand($"DROP SCHEMA {schema} CASCADE");
            await drop.ExecuteNonQueryAsync();
        }
    }
}

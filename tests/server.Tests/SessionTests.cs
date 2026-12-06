using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Npgsql;

namespace server.Tests;

public class SessionTests
{
    private static async Task<HttpResponseMessage> GetSession(HttpClient client, string? authorization)
    {
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "/session");
        if (authorization != null) request.Headers.TryAddWithoutValidation("Authorization", authorization);
        return await client.SendAsync(request);
    }

    private static async Task<long> GetUserId(HttpClient client, string session_token)
    {
        using HttpResponseMessage response = await GetSession(client, $"Bearer {session_token}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return body.RootElement.GetProperty("user_id").GetInt64();
    }

    [PostgresFact]
    public async Task Login_RejectsWrongCredentials()
    {
        await ServerTest.WithDatabase(async database =>
        {
            await using WebApplication app = await ServerTest.StartServer(database);
            using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            await ServerTest.Register(client, "alice");
            using HttpResponseMessage unknown = await client.PostAsJsonAsync("/login", new { login = "other", password = "first" });
            using HttpResponseMessage wrong = await client.PostAsJsonAsync("/login", new { login = "alice", password = "wrong" });

            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
            Assert.Equal(wrong.StatusCode, unknown.StatusCode);
            Assert.Equal(await wrong.Content.ReadAsStringAsync(), await unknown.Content.ReadAsStringAsync());
            await using NpgsqlCommand count = database.CreateCommand("SELECT count(*) FROM sessions");
            Assert.Equal(0L, await count.ExecuteScalarAsync());
            await app.StopAsync();
        });
    }

    [PostgresFact]
    public async Task Login_UsesStoredIterations()
    {
        await ServerTest.WithDatabase(async database =>
        {
            await using WebApplication app = await ServerTest.StartServer(database);
            using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            const int iterations = 610000;
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2("first", salt, iterations, HashAlgorithmName.SHA256, 32);
            await using NpgsqlCommand insert = database.CreateCommand("""
                INSERT INTO users (login, password_salt, password_hash, iterations)
                VALUES ('alice', $1, $2, $3) RETURNING id
                """);
            insert.Parameters.AddWithValue(salt);
            insert.Parameters.AddWithValue(hash);
            insert.Parameters.AddWithValue(iterations);
            object? id = await insert.ExecuteScalarAsync();

            string session_token = await ServerTest.Login(client, "alice");
            Assert.Equal(id, await GetUserId(client, session_token));
            await app.StopAsync();
        });
    }

    [PostgresFact]
    public async Task Session_ChecksOwnerHashAndExpirationAfterRestart()
    {
        await ServerTest.WithDatabase(async database =>
        {
            string alice_token, bob_token;
            long alice_id, bob_id;
            await using (WebApplication app = await ServerTest.StartServer(database))
            {
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                await ServerTest.Register(client, "alice");
                await ServerTest.Register(client, "bob");
                alice_token = await ServerTest.Login(client, "alice");
                bob_token = await ServerTest.Login(client, "bob");
                alice_id = await GetUserId(client, alice_token);
                bob_id = await GetUserId(client, bob_token);
                Assert.NotEqual(alice_id, bob_id);
                Assert.NotEqual(alice_token, await ServerTest.Login(client, "alice"));
                await app.StopAsync();
            }

            await using (WebApplication app = await ServerTest.StartServer(database))
            {
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                Assert.Equal(alice_id, await GetUserId(client, alice_token));
                Assert.Equal(bob_id, await GetUserId(client, bob_token));

                byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(alice_token));
                await using NpgsqlCommand owner = database.CreateCommand("""
                    SELECT u.login FROM sessions s JOIN users u ON u.id = s.user_id
                    WHERE s.token_hash = $1 AND u.id = $2
                        AND s.expires_at BETWEEN CURRENT_TIMESTAMP + INTERVAL '23 hours' AND CURRENT_TIMESTAMP + INTERVAL '24 hours'
                    """);
                owner.Parameters.AddWithValue(hash);
                owner.Parameters.AddWithValue(alice_id);
                Assert.Equal("alice", await owner.ExecuteScalarAsync());

                await using NpgsqlCommand expire = database.CreateCommand("UPDATE sessions SET expires_at = CURRENT_TIMESTAMP WHERE token_hash = $1");
                expire.Parameters.AddWithValue(hash);
                Assert.Equal(1, await expire.ExecuteNonQueryAsync());
                foreach (string? header in new[] { null, "Bearer", "Bearer abc", $"Bearer {new string('0', 64)}", $"Basic {bob_token}", $"Bearer {alice_token}" })
                {
                    using HttpResponseMessage denied = await GetSession(client, header);
                    Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
                    Assert.Contains(denied.Headers.WwwAuthenticate, value => value.Scheme == "Bearer");
                }
                Assert.Equal(bob_id, await GetUserId(client, bob_token));
                await app.StopAsync();
            }
        });
    }
}

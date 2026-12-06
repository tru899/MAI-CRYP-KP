using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Npgsql;

namespace server.Tests;

public class FilesTests
{
    private static async Task<long> SignIn(HttpClient client, string login)
    {
        await ServerTest.Register(client, login);
        string session_token = await ServerTest.Login(client, login);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", session_token);
        using HttpResponseMessage response = await client.GetAsync("/session");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return body.RootElement.GetProperty("user_id").GetInt64();
    }

    private static async Task<Dictionary<string, long>> GetFiles(HttpClient client)
    {
        using HttpResponseMessage response = await client.GetAsync("/files");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return body.RootElement.EnumerateArray().ToDictionary(
            file => file.GetProperty("path").GetString()!,
            file => file.GetProperty("size").GetInt64());
    }

    [PostgresFact]
    public async Task ListFiles_UsesOnlyTheTokenOwnersDirectory()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient alice = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                using HttpClient bob = new HttpClient { BaseAddress = alice.BaseAddress };
                long alice_id = await SignIn(alice, "alice");
                long bob_id = await SignIn(bob, "bob");
                Assert.Empty(await GetFiles(alice));
                Assert.Empty(await GetFiles(bob));

                DirectoryInfo alice_dir = data.CreateSubdirectory(alice_id.ToString(CultureInfo.InvariantCulture));
                DirectoryInfo docs = alice_dir.CreateSubdirectory("docs");
                DirectoryInfo bob_dir = data.CreateSubdirectory(bob_id.ToString(CultureInfo.InvariantCulture));
                await File.WriteAllBytesAsync(Path.Combine(alice_dir.FullName, "same.bin"), new byte[9]);
                await File.WriteAllBytesAsync(Path.Combine(docs.FullName, "отчёт.bin"), []);
                await File.WriteAllBytesAsync(Path.Combine(bob_dir.FullName, "same.bin"), new byte[4]);
                await File.WriteAllBytesAsync(Path.Combine(bob_dir.FullName, "other.bin"), new byte[1]);

                Dictionary<string, long> alice_files = await GetFiles(alice);
                Assert.Equal(2, alice_files.Count);
                Assert.Equal(9L, alice_files["/same.bin"]);
                Assert.Equal(0L, alice_files["/docs/отчёт.bin"]);
                Dictionary<string, long> bob_files = await GetFiles(bob);
                Assert.Equal(2, bob_files.Count);
                Assert.Equal(4L, bob_files["/same.bin"]);
                Assert.Equal(1L, bob_files["/other.bin"]);

                await using NpgsqlCommand expire = database.CreateCommand("UPDATE sessions SET expires_at = CURRENT_TIMESTAMP WHERE user_id = $1");
                expire.Parameters.AddWithValue(alice_id);
                await expire.ExecuteNonQueryAsync();
                using HttpResponseMessage expired = await alice.GetAsync("/files");
                Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
                Assert.Equal(bob_files, await GetFiles(bob));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    [PostgresFact]
    public async Task ListFiles_RequiresBearerToken()
    {
        await ServerTest.WithDatabase(async database =>
        {
            await using WebApplication app = await ServerTest.StartServer(database);
            using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
            using HttpResponseMessage missing = await client.GetAsync("/files");
            Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
            Assert.Contains(missing.Headers.WwwAuthenticate, header => header.Scheme == "Bearer");

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", new string('0', 64));
            using HttpResponseMessage unknown = await client.GetAsync("/files");
            Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
            await app.StopAsync();
        });
    }
}

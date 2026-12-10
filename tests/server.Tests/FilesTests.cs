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

    private static async Task<HttpStatusCode> Upload(HttpClient client, string path, byte[] bytes)
    {
        using ByteArrayContent content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using HttpResponseMessage response = await client.PostAsync("/files?path=" + Uri.EscapeDataString(path), content);
        return response.StatusCode;
    }

    [PostgresFact]
    public async Task Upload_StoresEachUsersBytesAndRejectsDuplicates()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient alice = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                using HttpClient bob = new HttpClient { BaseAddress = alice.BaseAddress };
                Assert.Equal(HttpStatusCode.Unauthorized, await Upload(alice, "/docs/report.bin", [1]));
                Assert.Empty(data.EnumerateFileSystemInfos());
                long alice_id = await SignIn(alice, "alice");
                long bob_id = await SignIn(bob, "bob");

                const string path = "/docs/отчёт 1.bin";
                byte[] plain = new byte[160003];
                new Random(1).NextBytes(plain);
                Assert.Equal(HttpStatusCode.Created, await Upload(alice, path, plain));
                Assert.Empty(await GetFiles(bob));
                Assert.Equal(HttpStatusCode.Created, await Upload(bob, path, []));
                Assert.Equal(HttpStatusCode.Conflict, await Upload(alice, path, [1, 2, 3]));
                Assert.Equal(new Dictionary<string, long> { [path] = plain.Length }, await GetFiles(alice));
                Assert.Equal(new Dictionary<string, long> { [path] = 0 }, await GetFiles(bob));

                string alice_dir = Path.Combine(data.FullName, alice_id.ToString(CultureInfo.InvariantCulture));
                string bob_dir = Path.Combine(data.FullName, bob_id.ToString(CultureInfo.InvariantCulture));
                Assert.Equal(plain, await File.ReadAllBytesAsync(Path.Combine(alice_dir, "docs", "отчёт 1.bin")));
                Assert.Empty(await File.ReadAllBytesAsync(Path.Combine(bob_dir, "docs", "отчёт 1.bin")));
                foreach (string invalid in new[] { "", "/", "relative", "/docs/", "/docs//a", "/../other" })
                {
                    Assert.Equal(HttpStatusCode.BadRequest, await Upload(alice, invalid, [1]));
                }
                Assert.Equal(HttpStatusCode.Conflict, await Upload(alice, "/docs", [1]));
                Assert.Equal(HttpStatusCode.Conflict, await Upload(alice, path + "/nested", [1]));

                byte[] first = [1, 2, 0], second = [0, 9];
                HttpStatusCode[] codes = await Task.WhenAll(Upload(alice, "/race.bin", first), Upload(alice, "/race.bin", second));
                Assert.Contains(HttpStatusCode.Created, codes);
                Assert.Contains(HttpStatusCode.Conflict, codes);
                Assert.Equal(codes[0] == HttpStatusCode.Created ? first : second, await File.ReadAllBytesAsync(Path.Combine(alice_dir, "race.bin")));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    private class InterruptedBody : HttpContent
    {
        public TaskCompletionSource Interrupt { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(new byte[65536]);
            await stream.FlushAsync();
            await Interrupt.Task.WaitAsync(TimeSpan.FromSeconds(10));
            throw new IOException("test upload interrupted");
        }
    }

    private static async Task WaitForFileCount(string directory, int count)
    {
        using CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (!Directory.Exists(directory) || Directory.GetFiles(directory).Length != count)
        {
            await Task.Delay(20, timeout.Token);
        }
    }

    [PostgresFact]
    public async Task Upload_InterruptedBodyStaysHiddenAndCanBeRetried()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                long id = await SignIn(client, "alice");
                string directory = Path.Combine(data.FullName, id.ToString(CultureInfo.InvariantCulture));
                using InterruptedBody body = new InterruptedBody();
                Task<HttpResponseMessage> upload = client.PostAsync("/files?path=/partial.bin", body);
                try
                {
                    await WaitForFileCount(directory, 1);
                    Assert.Empty(await GetFiles(client));
                }
                finally
                {
                    body.Interrupt.TrySetResult();
                }
                await Assert.ThrowsAsync<HttpRequestException>(() => upload);
                await WaitForFileCount(directory, 0);
                Assert.Equal(HttpStatusCode.Created, await Upload(client, "/partial.bin", [7]));
                Assert.Equal(new Dictionary<string, long> { ["/partial.bin"] = 1 }, await GetFiles(client));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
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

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

    private static async Task<byte[]> Download(HttpClient client, string path, HttpStatusCode expected = HttpStatusCode.OK)
    {
        using HttpResponseMessage response = await client.GetAsync("/files/download?path=" + Uri.EscapeDataString(path));
        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            Assert.Equal("application/octet-stream", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal(Path.GetFileName(path), response.Content.Headers.ContentDisposition?.FileNameStar);
            Assert.True(response.Headers.CacheControl?.NoStore);
        }
        return await response.Content.ReadAsByteArrayAsync();
    }

    private static async Task<HttpStatusCode> Delete(HttpClient client, string path)
    {
        using HttpResponseMessage response = await client.DeleteAsync("/files?path=" + Uri.EscapeDataString(path));
        return response.StatusCode;
    }

    [PostgresFact]
    public async Task Delete_RemovesOnlyTheTokenOwnersFile()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient alice = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                using HttpClient bob = new HttpClient { BaseAddress = alice.BaseAddress };
                await SignIn(alice, "alice");
                await SignIn(bob, "bob");

                const string path = "/docs/отчёт 1.bin";
                byte[] first = [0, 1, 255], second = [2, 0];
                Assert.Equal(HttpStatusCode.Created, await Upload(alice, path, first));
                Assert.Equal(HttpStatusCode.NotFound, await Delete(bob, path));
                Assert.Equal(first, await Download(alice, path));

                Assert.Equal(HttpStatusCode.Created, await Upload(bob, path, second));
                Assert.Equal(HttpStatusCode.Created, await Upload(alice, "/docs/empty.bin", []));
                Assert.Equal(HttpStatusCode.NoContent, await Delete(alice, path));
                Assert.Equal(HttpStatusCode.NotFound, await Delete(alice, path));
                await Download(alice, path, HttpStatusCode.NotFound);
                Assert.Equal(new Dictionary<string, long> { ["/docs/empty.bin"] = 0 }, await GetFiles(alice));
                Assert.Equal(new Dictionary<string, long> { [path] = second.Length }, await GetFiles(bob));
                Assert.Equal(second, await Download(bob, path));

                Assert.Equal(HttpStatusCode.NoContent, await Delete(alice, "/docs/empty.bin"));
                Assert.Empty(await GetFiles(alice));
                Assert.Equal(HttpStatusCode.Created, await Upload(alice, path, second));
                Assert.Equal(second, await Download(alice, path));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    [PostgresFact]
    public async Task Delete_RequiresTokenAndValidFilePath()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                const string path = "/docs/report.bin";
                Assert.Equal(HttpStatusCode.Unauthorized, await Delete(client, path));
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", new string('0', 64));
                Assert.Equal(HttpStatusCode.Unauthorized, await Delete(client, path));
                client.DefaultRequestHeaders.Authorization = null;
                long id = await SignIn(client, "alice");
                byte[] bytes = [7];
                Assert.Equal(HttpStatusCode.Created, await Upload(client, path, bytes));

                using HttpResponseMessage missing = await client.DeleteAsync("/files");
                Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
                using HttpResponseMessage duplicate = await client.DeleteAsync("/files?path=/docs/report.bin&path=/other");
                Assert.Equal(HttpStatusCode.BadRequest, duplicate.StatusCode);
                foreach (string invalid in new[] { "/", "relative", "/docs/../docs/report.bin", "/docs//report.bin" })
                {
                    Assert.Equal(HttpStatusCode.BadRequest, await Delete(client, invalid));
                }
                Assert.Equal(HttpStatusCode.NotFound, await Delete(client, "/docs"));
                if (!OperatingSystem.IsWindows())
                {
                    string directory = Path.Combine(data.FullName, id.ToString(CultureInfo.InvariantCulture));
                    Directory.CreateSymbolicLink(Path.Combine(directory, "link"), Path.Combine(directory, "docs"));
                    File.CreateSymbolicLink(Path.Combine(directory, "link.bin"), Path.Combine(directory, "docs", "report.bin"));
                    Assert.Equal(HttpStatusCode.NotFound, await Delete(client, "/link/report.bin"));
                    Assert.Equal(HttpStatusCode.NotFound, await Delete(client, "/link.bin"));
                }
                Assert.Equal(bytes, await Download(client, path));

                await using NpgsqlCommand expire = database.CreateCommand("UPDATE sessions SET expires_at = CURRENT_TIMESTAMP WHERE user_id = $1");
                expire.Parameters.AddWithValue(id);
                await expire.ExecuteNonQueryAsync();
                Assert.Equal(HttpStatusCode.Unauthorized, await Delete(client, path));
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await ServerTest.Login(client, "alice"));
                Assert.Equal(bytes, await Download(client, path));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    [PostgresFact]
    public async Task Download_ReturnsOnlyTheTokenOwnersBytes()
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

                const string path = "/docs/отчёт 1.bin";
                byte[] first = new byte[160003];
                new Random(1).NextBytes(first);
                byte[] second = [0, 255, 1, 0];
                Assert.Equal(HttpStatusCode.Created, await Upload(alice, path, first));
                Assert.Empty(await Download(bob, path, HttpStatusCode.NotFound));
                Assert.False(Directory.Exists(Path.Combine(data.FullName, bob_id.ToString(CultureInfo.InvariantCulture))));

                Assert.Equal(HttpStatusCode.Created, await Upload(bob, path, second));
                Assert.Equal(first, await Download(alice, path));
                Assert.Equal(second, await Download(bob, path));
                Assert.Equal(HttpStatusCode.Created, await Upload(bob, "/docs/empty.bin", []));
                Assert.Empty(await Download(bob, "/docs/empty.bin"));
                Assert.Empty(await Download(alice, "/docs/empty.bin", HttpStatusCode.NotFound));

                await using NpgsqlCommand expire = database.CreateCommand("UPDATE sessions SET expires_at = CURRENT_TIMESTAMP WHERE user_id = $1");
                expire.Parameters.AddWithValue(alice_id);
                await expire.ExecuteNonQueryAsync();
                await Download(alice, path, HttpStatusCode.Unauthorized);
                Assert.Equal(second, await Download(bob, path));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    [PostgresFact]
    public async Task Download_RequiresTokenAndValidFilePath()
    {
        await ServerTest.WithDatabase(async database =>
        {
            DirectoryInfo data = Directory.CreateTempSubdirectory();
            try
            {
                await using WebApplication app = await ServerTest.StartServer(database, data.FullName);
                using HttpClient client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()) };
                const string path = "/docs/report.bin";
                await Download(client, path, HttpStatusCode.Unauthorized);
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", new string('0', 64));
                await Download(client, path, HttpStatusCode.Unauthorized);
                client.DefaultRequestHeaders.Authorization = null;
                long id = await SignIn(client, "alice");
                Assert.Equal(HttpStatusCode.Created, await Upload(client, path, [1]));

                using HttpResponseMessage missing = await client.GetAsync("/files/download");
                Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
                using HttpResponseMessage duplicate = await client.GetAsync("/files/download?path=/docs/report.bin&path=/other");
                Assert.Equal(HttpStatusCode.BadRequest, duplicate.StatusCode);
                foreach (string invalid in new[] { "", "/", "relative", "/docs/", "/docs//a", "/../other", "/docs/./report.bin", "/docs\\report.bin" })
                {
                    await Download(client, invalid, HttpStatusCode.BadRequest);
                }
                await Download(client, "/docs", HttpStatusCode.NotFound);
                await Download(client, path + "/nested", HttpStatusCode.NotFound);
                await Download(client, "/docs/missing.bin", HttpStatusCode.NotFound);

                if (!OperatingSystem.IsWindows())
                {
                    string directory = Path.Combine(data.FullName, id.ToString(CultureInfo.InvariantCulture));
                    Directory.CreateSymbolicLink(Path.Combine(directory, "link"), Path.Combine(directory, "docs"));
                    File.CreateSymbolicLink(Path.Combine(directory, "link.bin"), Path.Combine(directory, "docs", "report.bin"));
                    await Download(client, "/link/report.bin", HttpStatusCode.NotFound);
                    await Download(client, "/link.bin", HttpStatusCode.NotFound);
                }
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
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

    [PostgresFact]
    public async Task Upload_RejectedPathRemovesOnlyNewDirectories()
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
                string existing = Path.Combine(directory, "existing");
                Directory.CreateDirectory(existing);
                byte[] original = [1, 2, 3];
                Assert.Equal(HttpStatusCode.Created, await Upload(client, "/original", original));

                string part = "/" + new string('a', 210);
                string nested = "/existing/free" + string.Concat(Enumerable.Repeat(part, 21)) + "/file";
                Assert.Equal(HttpStatusCode.BadRequest, await Upload(client, nested, [4]));
                Assert.True(Directory.Exists(existing));
                Assert.Empty(Directory.GetFileSystemEntries(existing));
                Assert.Equal(original, await Download(client, "/original"));
                Assert.Equal(new Dictionary<string, long> { ["/original"] = 3 }, await GetFiles(client));
                Assert.Equal(HttpStatusCode.Created, await Upload(client, "/existing/free", [5]));
                Assert.Equal(new byte[] { 5 }, await Download(client, "/existing/free"));
                await app.StopAsync();
            }
            finally
            {
                data.Delete(true);
            }
        });
    }

    [PostgresFact]
    public async Task Upload_InterruptedNestedUploadKeepsParallelFile()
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
                Task<HttpResponseMessage> upload = client.PostAsync("/files?path=/docs/free/partial.bin", body);
                try
                {
                    await WaitForFileCount(directory, 1);
                    Assert.Equal(HttpStatusCode.Created, await Upload(client, "/docs/ready.bin", [7]));
                }
                finally
                {
                    body.Interrupt.TrySetResult();
                }
                await Assert.ThrowsAsync<HttpRequestException>(() => upload);
                await WaitForFileCount(directory, 0);
                Assert.Equal(new byte[] { 7 }, await Download(client, "/docs/ready.bin"));
                Assert.Equal(HttpStatusCode.Created, await Upload(client, "/docs/free", [9]));
                Assert.Equal(new byte[] { 9 }, await Download(client, "/docs/free"));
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
                    await Download(client, "/partial.bin", HttpStatusCode.NotFound);
                    string temporary = Path.GetFileName(Directory.GetFiles(directory).Single());
                    await Download(client, "/" + temporary, HttpStatusCode.BadRequest);
                    Assert.Equal(HttpStatusCode.NotFound, await Delete(client, "/partial.bin"));
                    Assert.Equal(HttpStatusCode.BadRequest, await Delete(client, "/" + temporary));
                    Assert.True(File.Exists(Path.Combine(directory, temporary)));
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

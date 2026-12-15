using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace client;

internal class FileEntry
{
    public required string Path { get; init; }
    public long Size { get; init; }
}

internal class ApiClient
{
    private class LoginResponse
    {
        public string? Token { get; init; }
    }

    private readonly HttpClient http;
    private string? session_token;
    public bool IsSignedIn => session_token != null;

    public ApiClient(HttpClient http)
    {
        this.http = http;
    }

    public async Task<bool> Register(string login, string password)
    {
        using CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using HttpResponseMessage response = await http.PostAsJsonAsync("register", new { login, password }, timeout.Token);
        if (response.StatusCode == HttpStatusCode.Conflict) return false;
        response.EnsureSuccessStatusCode();
        return true;
    }

    public async Task<bool> Login(string login, string password)
    {
        session_token = null;
        using CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using HttpResponseMessage response = await http.PostAsJsonAsync("login", new { login, password }, timeout.Token);
        if (response.StatusCode == HttpStatusCode.Unauthorized) return false;
        response.EnsureSuccessStatusCode();

        LoginResponse? body = await response.Content.ReadFromJsonAsync<LoginResponse>(timeout.Token);
        if (body?.Token is not string token || token.Length != 64 || !token.All(Uri.IsHexDigit))
            throw new InvalidDataException("Сервер вернул некорректный токен");

        session_token = token;
        return true;
    }

    public async Task<FileEntry[]?> GetFiles()
    {
        if (session_token == null) return null;

        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "files");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session_token);
        using CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using HttpResponseMessage response = await http.SendAsync(request, timeout.Token);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            session_token = null;
            return null;
        }

        response.EnsureSuccessStatusCode();
        FileEntry[]? files = await response.Content.ReadFromJsonAsync<FileEntry[]>(timeout.Token);
        if (files == null || files.Any(file => file?.Path == null))
            throw new InvalidDataException("Сервер вернул некорректный список файлов");

        return files;
    }

    public async Task<HttpStatusCode> UploadFile(string path, Stream encrypted)
    {
        if (session_token == null) return HttpStatusCode.Unauthorized;

        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, "files?path=" + Uri.EscapeDataString(path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session_token);
        request.Content = new StreamContent(encrypted);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        using HttpResponseMessage response = await http.SendAsync(request);
        if (response.StatusCode == HttpStatusCode.Unauthorized) session_token = null;
        return response.StatusCode;
    }

    public async Task<HttpStatusCode> DownloadFile(string path, Stream encrypted)
    {
        if (session_token == null) return HttpStatusCode.Unauthorized;

        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "files/download?path=" + Uri.EscapeDataString(path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session_token);
        using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        if (response.StatusCode == HttpStatusCode.Unauthorized) session_token = null;
        if (response.StatusCode == HttpStatusCode.OK) await response.Content.CopyToAsync(encrypted);
        return response.StatusCode;
    }

    public async Task<HttpStatusCode> DeleteFile(string path)
    {
        if (session_token == null) return HttpStatusCode.Unauthorized;

        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Delete, "files?path=" + Uri.EscapeDataString(path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session_token);
        using CancellationTokenSource timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using HttpResponseMessage response = await http.SendAsync(request, timeout.Token);
        if (response.StatusCode == HttpStatusCode.Unauthorized) session_token = null;
        return response.StatusCode;
    }
}

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;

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
    private readonly TimeSpan download_timeout;
    private string? session_token;
    public bool IsSignedIn => session_token != null;

    public ApiClient(HttpClient http, TimeSpan? download_timeout = null)
    {
        this.http = http;
        this.download_timeout = download_timeout ?? TimeSpan.FromSeconds(15);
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

    public void CheckServerPath(string path)
    {
        const int MAX_REQUEST_LINE = 8192;
        if (path.Length > MAX_REQUEST_LINE)
            throw new InvalidDataException("Путь на сервере слишком длинный");
        if (!path.StartsWith('/') || path.EndsWith('/') || path.Contains('\\') || path.Contains('\0'))
            throw new InvalidDataException("Укажи абсолютный путь на сервере с именем файла");

        foreach (string part in path[1..].Split('/'))
        {
            if (part.Length == 0 || part is "." or "..")
                throw new InvalidDataException("Укажи путь без пустых частей, . и ..");
            if (part.EnumerateRunes().Count() > 255)
                throw new InvalidDataException("Название файла или папки слишком длинное");
        }

        int request_length = "GET files/download?path= HTTP/1.1\r\n".Length
            + http.BaseAddress!.AbsolutePath.Length + Uri.EscapeDataString(path).Length;
        if (request_length > MAX_REQUEST_LINE)
            throw new InvalidDataException("Путь на сервере слишком длинный");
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
        using CancellationTokenSource headers_timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, headers_timeout.Token);
        headers_timeout.CancelAfter(Timeout.Infinite);
        if (response.StatusCode == HttpStatusCode.Unauthorized) session_token = null;
        if (response.StatusCode != HttpStatusCode.OK) return response.StatusCode;

        using Stream input = await response.Content.ReadAsStreamAsync();
        byte[] buffer = new byte[65536];
        while (true)
        {
            int read = await ReadDownloadChunk(input, buffer);
            if (read == 0) break;
            await encrypted.WriteAsync(buffer.AsMemory(0, read));
        }
        return response.StatusCode;
    }

    private async Task<int> ReadDownloadChunk(Stream input, byte[] buffer)
    {
        using CancellationTokenSource idle = new CancellationTokenSource(download_timeout);
        try
        {
            return await input.ReadAsync(buffer, idle.Token);
        }
        catch (OperationCanceledException ex) when (idle.IsCancellationRequested)
        {
            throw new TimeoutException("Скачивание остановлено. Сервер перестал передавать данные. Попробуй ещё раз.", ex);
        }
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

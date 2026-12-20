using System.Net;
using System.Net.Http.Json;
using client;

namespace client.Tests;

public class DownloadTests
{
    private class DownloadStream : MemoryStream
    {
        private readonly bool stall;

        public DownloadStream(bool stall) : base([1, 2, 3, 4, 5, 6])
        {
            this.stall = stall;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (Position == Length) return 0;
            if (stall && Position > 0) await Task.Delay(Timeout.Infinite, token);
            else if (!stall) await Task.Delay(100, token);
            return await base.ReadAsync(buffer[..1], token);
        }
    }

    private class Server : HttpMessageHandler
    {
        private readonly string token = new string('a', 64);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation_token)
        {
            if (request.RequestUri!.AbsolutePath == "/login")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { token }) });

            Assert.Equal("Bearer " + token, request.Headers.Authorization?.ToString());
            if (request.RequestUri.AbsolutePath == "/files")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(Array.Empty<FileEntry>()) });

            bool stall = request.RequestUri.Query.Contains("stalled");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new DownloadStream(stall)) });
        }
    }

    [Fact]
    public async Task Download_StopsOnIdleAndReusesSession()
    {
        using HttpClient http = new HttpClient(new Server()) { BaseAddress = new Uri("http://localhost/") };
        ApiClient api = new ApiClient(http, TimeSpan.FromMilliseconds(400));
        Assert.True(await api.Login("alice", "first"));

        using MemoryStream partial = new MemoryStream();
        Task<HttpStatusCode> download = api.DownloadFile("/stalled", partial);
        await Assert.ThrowsAsync<TimeoutException>(() => download).WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal(1, partial.Length);
        Assert.Empty((await api.GetFiles())!);
    }

    [Fact]
    public async Task Download_AllowsProgressBeyondIdleTimeout()
    {
        using HttpClient http = new HttpClient(new Server()) { BaseAddress = new Uri("http://localhost/") };
        ApiClient api = new ApiClient(http, TimeSpan.FromMilliseconds(400));
        Assert.True(await api.Login("alice", "first"));
        using MemoryStream result = new MemoryStream();
        Assert.Equal(HttpStatusCode.OK, await api.DownloadFile("/slow", result).WaitAsync(TimeSpan.FromSeconds(4)));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6 }, result.ToArray());
    }
}

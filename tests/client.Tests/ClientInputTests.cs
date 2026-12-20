using System.Diagnostics;
using System.IO.Pipes;
using System.Text;
using client;
using crypto_context;

namespace client.Tests;

public class ClientInputTests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("я", "")]
    [InlineData("пароль🎓", "пароль")]
    [InlineData("🎓🎓", "🎓")]
    [InlineData("🎓а", "🎓")]
    public void Backspace_RemovesLastCharacter(string input, string expected)
    {
        StringBuilder password = new StringBuilder(input);
        ClientInput.RemoveLastCharacter(password);
        Assert.Equal(expected, ClientInput.CheckPassword(password.ToString()));
    }

    [Fact]
    public void Password_PreservesUnicodeAndRejectsIncompletePairs()
    {
        Assert.Null(ClientInput.CheckPassword(null));
        Assert.Equal("пароль🎓", ClientInput.CheckPassword("пароль🎓"));
        Assert.Throws<InvalidDataException>(() => ClientInput.CheckPassword("a\uD83C"));
        Assert.Throws<InvalidDataException>(() => ClientInput.CheckPassword("\uDF93b"));
    }

    [Theory]
    [InlineData("/отчёты/моё фото 🎓.bin", true)]
    [InlineData("/a+b % #?.txt", true)]
    [InlineData("", false)]
    [InlineData("/", false)]
    [InlineData("report.bin", false)]
    [InlineData("/docs/", false)]
    [InlineData("/docs//x", false)]
    [InlineData("/docs/./x", false)]
    [InlineData("/docs/../x", false)]
    [InlineData("/a\\b", false)]
    [InlineData("/a\0b", false)]
    public void ServerPath_ChecksComponents(string path, bool valid)
    {
        using HttpClient http = new HttpClient { BaseAddress = new Uri("http://localhost/") };
        ApiClient api = new ApiClient(http);
        if (valid) api.CheckServerPath(path);
        else Assert.Throws<InvalidDataException>(() => api.CheckServerPath(path));
    }

    [Theory]
    [InlineData("/отчёты/моё фото 🎓.bin", "/отчёты/моё фото 🎓.bin")]
    [InlineData("/notes?1.txt", "/notes?1.txt")]
    [InlineData("/notes\t1.txt", @"/notes\u00091.txt")]
    [InlineData(@"/notes\u00091.txt", @"/notes\\u00091.txt")]
    [InlineData("/a\r\n\u001b\u007f\u0085", @"/a\u000D\u000A\u001B\u007F\u0085")]
    [InlineData("/a\u2028\u2029\u202e", @"/a\u2028\u2029\u202E")]
    public void ServerPath_DisplayIsReversible(string path, string expected)
    {
        string shown = ClientInput.EscapePath(path);
        Assert.Equal(expected, shown);
        Assert.DoesNotContain(shown, char.IsControl);
        Assert.Equal(path, ClientInput.ParsePath(shown));
    }

    [Theory]
    [InlineData(@"/a\")]
    [InlineData(@"/a\u00")]
    [InlineData(@"/a\u000G")]
    [InlineData(@"/a\u002F")]
    public void ServerPath_RejectsInvalidEscapes(string path)
    {
        Assert.Throws<InvalidDataException>(() => ClientInput.ParsePath(path));
    }

    [Fact]
    public void ServerPath_ChecksEncodedLength()
    {
        using HttpClient http = new HttpClient { BaseAddress = new Uri("http://localhost/api/") };
        ApiClient api = new ApiClient(http);
        api.CheckServerPath("/" + new string('a', 255));
        Assert.Throws<InvalidDataException>(() => api.CheckServerPath("/" + new string('a', 256)));
        Assert.Throws<InvalidDataException>(() => api.CheckServerPath("/" + new string('x', 1000000)));
        string part = "/" + new string('я', 100);
        string long_path = string.Concat(Enumerable.Repeat(part, 15));
        Assert.Throws<InvalidDataException>(() => api.CheckServerPath(long_path));
    }

    [Fact]
    public void OpenInputFile_AcceptsEmptyFileAndRejectsDirectory()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string path = Path.Combine(directory.FullName, "пустой файл.bin");
            File.WriteAllBytes(path, []);
            using FileStream input = ClientInput.OpenInputFile(path);
            Assert.Equal(0, input.Length);
            Assert.Throws<InvalidDataException>(() => ClientInput.OpenInputFile(directory.FullName));
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public async Task OpenInputFile_ChecksUnixFileTypeAndFollowsLinks()
    {
        if (OperatingSystem.IsWindows()) return;
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string pipe = Path.Combine(directory.FullName, "pipe");
            using Process create = Process.Start(new ProcessStartInfo("mkfifo") { ArgumentList = { pipe } })!;
            create.WaitForExit();
            Assert.Equal(0, create.ExitCode);
            await Task.Run(() => Assert.Throws<InvalidDataException>(() => ClientInput.OpenInputFile(pipe)))
                .WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Throws<InvalidDataException>(() => ClientInput.OpenInputFile("/dev/null"));
            string link = Path.Combine(directory.FullName, "link");
            File.CreateSymbolicLink(link, pipe);
            await Task.Run(() => Assert.Throws<InvalidDataException>(() => ClientInput.OpenInputFile(link)))
                .WaitAsync(TimeSpan.FromSeconds(5));
            File.Delete(link);
            string regular = Path.Combine(directory.FullName, "regular");
            File.WriteAllBytes(regular, [23]);
            File.CreateSymbolicLink(link, regular);
            using FileStream input = ClientInput.OpenInputFile(link);
            Assert.Equal(23, input.ReadByte());
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public async Task Encrypt_RejectsPipeBeforeWritingHeader()
    {
        using AnonymousPipeServerStream input = new AnonymousPipeServerStream(PipeDirection.In);
        using MemoryStream output = new MemoryStream();
        await Assert.ThrowsAsync<InvalidDataException>(() => FileEncryption.Encrypt(input, output,
            CipherAlgorithm.RC5, EncryptionMode.CTR, PaddingMode.ZEROS, "пароль"));
        Assert.Equal(0, output.Length);
    }
}

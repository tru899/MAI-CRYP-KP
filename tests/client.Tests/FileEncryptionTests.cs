using System.Security.Cryptography;
using crypto_context;
using PaddingMode = crypto_context.PaddingMode;

namespace client.Tests;

public class FileEncryptionTests
{
    private const string PASSWORD = "demo-пароль";
    private const string TAG_ERROR = "Неверный пароль файла или контейнер KP23 повреждён";

    [Theory]
    [InlineData(CipherAlgorithm.RC5, EncryptionMode.CTR, PaddingMode.ZEROS, 0)]
    [InlineData(CipherAlgorithm.RC5, EncryptionMode.CBC, PaddingMode.ZEROS, 524289)]
    [InlineData(CipherAlgorithm.MAGENTA, EncryptionMode.CBC, PaddingMode.PKCS7, 0)]
    [InlineData(CipherAlgorithm.MAGENTA, EncryptionMode.RD, PaddingMode.ZEROS, 33)]
    public async Task V3_ChecksTagAndRestoresOriginal(CipherAlgorithm algorithm, EncryptionMode mode, PaddingMode padding, int length)
    {
        byte[] plain = new byte[length];
        new Random(23).NextBytes(plain);
        if (length >= 2) Array.Clear(plain, length - 2, 2);
        byte[] container = await Encrypt(plain, algorithm, mode, padding);
        using MemoryStream input = new MemoryStream(container, writable: false);
        FileHeader header = FileEnvelope.ReadHeader(input);
        Assert.Equal(3, header.Version);
        Assert.Empty(header.PasswordCheck);

        byte[] salt = [.. "KP23-v3"u8, .. header.Salt];
        byte[] material = Rfc2898DeriveBytes.Pbkdf2(PASSWORD, salt,
            header.Iterations, HashAlgorithmName.SHA256, 48);
        byte[] expected_tag = HMACSHA256.HashData(material.AsSpan(16), container.AsSpan(0, container.Length - 32));
        Assert.Equal(expected_tag, container[^32..]);

        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string target = Path.Combine(directory.FullName, "restored.bin");
            await FileEncryption.Decrypt(input, header, target, PASSWORD);
            Assert.Equal(plain, await File.ReadAllBytesAsync(target));
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public async Task V3_RejectsWrongPasswordAndChangesToHeaderCiphertextOrTag()
    {
        byte[] container = await Encrypt([0x41, 0, 0], CipherAlgorithm.RC5, EncryptionMode.CTR, PaddingMode.ZEROS);
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string target = Path.Combine(directory.FullName, "restored.bin");
            await CheckFailure(container, target, "wrong", TAG_ERROR);
            foreach (int index in new[] { 10, 16, 32, container.Length - 33, container.Length - 1 })
            {
                byte[] damaged = (byte[])container.Clone();
                damaged[index] ^= 1;
                await CheckFailure(damaged, target, PASSWORD, TAG_ERROR);
            }
            await CheckFailure(container[..^1], target, PASSWORD, "Размер шифротекста не соответствует заголовку KP23");
            await CheckFailure([.. container, 0], target, PASSWORD, "Размер шифротекста не соответствует заголовку KP23");
            Assert.Empty(directory.GetFiles());
        }
        finally
        {
            directory.Delete(true);
        }
    }

    [Fact]
    public async Task V2_StillRestoresLegacyFile()
    {
        byte[] salt = new byte[16];
        byte[] plain = [0x41, 0, 0];
        byte[] material = Rfc2898DeriveBytes.Pbkdf2(PASSWORD, salt, 600000, HashAlgorithmName.SHA256, 48);
        FileHeader header = new FileHeader
        {
            Version = FileEnvelope.LEGACY_VERSION,
            Algorithm = CipherAlgorithm.RC5,
            WordSize = 32,
            Rounds = 12,
            KeyLength = 16,
            Mode = EncryptionMode.CBC,
            Padding = PaddingMode.ZEROS,
            Iterations = 600000,
            Salt = salt,
            PasswordCheck = material[16..],
            InitialVector = new byte[8],
            OriginalLength = plain.Length
        };
        SymmetricCipher context = new SymmetricCipher(material[..16], header.Mode, header.Padding, new Rc5(), header.InitialVector);
        using MemoryStream input = new MemoryStream();
        FileEnvelope.WriteHeader(input, header);
        input.Write(context.Encrypt(plain));
        DirectoryInfo directory = Directory.CreateTempSubdirectory();
        try
        {
            string target = Path.Combine(directory.FullName, "restored.bin");
            await CheckFailure(input.ToArray(), target, "wrong", "Неверный пароль файла");
            input.Position = 0;
            await FileEncryption.Decrypt(input, FileEnvelope.ReadHeader(input), target, PASSWORD);
            Assert.Equal(plain, await File.ReadAllBytesAsync(target));
        }
        finally
        {
            directory.Delete(true);
        }
    }

    private static async Task CheckFailure(byte[] container, string target, string password, string message)
    {
        using MemoryStream input = new MemoryStream(container);
        FileHeader header = FileEnvelope.ReadHeader(input);
        InvalidDataException error = await Assert.ThrowsAsync<InvalidDataException>(() => FileEncryption.Decrypt(input, header, target, password));
        Assert.Equal(message, error.Message);
        Assert.False(File.Exists(target));
    }

    private static async Task<byte[]> Encrypt(byte[] plain, CipherAlgorithm algorithm, EncryptionMode mode, PaddingMode padding)
    {
        using MemoryStream input = new MemoryStream(plain);
        using MemoryStream output = new MemoryStream();
        await FileEncryption.Encrypt(input, output, algorithm, mode, padding, PASSWORD);
        return output.ToArray();
    }
}

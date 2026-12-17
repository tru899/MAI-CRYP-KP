using System.Security.Cryptography;
using crypto_context;
using PaddingMode = crypto_context.PaddingMode;

namespace client;

internal static class FileEncryption
{
    private const byte KEY_LENGTH = 16;
    private const int ITERATIONS = 600000;
    private const int MAX_ITERATIONS = 2000000;
    private const int SALT_SIZE = 16;
    private const int TAG_SIZE = 32;

    public static bool NeedsPadding(EncryptionMode mode) =>
        mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC;

    private static byte[] DeriveMaterial(string password, FileHeader header)
    {
        byte[] salt = header.Version == FileEnvelope.LEGACY_VERSION ? header.Salt : [.. "KP23-v3"u8, .. header.Salt];
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, header.Iterations, HashAlgorithmName.SHA256, header.KeyLength + TAG_SIZE);
    }

    private static async Task<byte[]> ComputeTag(Stream input, long length, ReadOnlyMemory<byte> key)
    {
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.Span);
        byte[] buffer = new byte[65536];
        while (length > 0)
        {
            int read = await input.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length)));
            if (read == 0) throw new EndOfStreamException("Контейнер KP23 оборвался");
            hmac.AppendData(buffer.AsSpan(0, read));
            length -= read;
        }
        return hmac.GetHashAndReset();
    }

    public static async Task Encrypt(Stream input, Stream output, CipherAlgorithm algorithm, EncryptionMode mode, PaddingMode padding, string password)
    {
        if (!input.CanSeek) throw new InvalidDataException("Выбери обычный файл для загрузки");
        if (!output.CanRead || !output.CanSeek)
            throw new ArgumentException("Для записи KP23 нужен поток с чтением и перемоткой", nameof(output));
        long input_start = input.Position;
        long original_length = input.Length - input_start;

        byte word_size = algorithm == CipherAlgorithm.RC5 ? (byte)32 : (byte)0;
        byte rounds = algorithm == CipherAlgorithm.RC5 ? (byte)12 : (byte)0;
        ISymmetricCipher cipher = CipherFactory.Create(algorithm, word_size, rounds);
        byte[] iv = mode == EncryptionMode.ECB ? [] : RandomNumberGenerator.GetBytes(cipher.BlockSize);
        long delta = mode == EncryptionMode.RD ? RandomNumberGenerator.GetInt32(1, int.MaxValue) | 1 : 0;
        FileHeader header = new FileHeader
        {
            Algorithm = algorithm,
            WordSize = word_size,
            Rounds = rounds,
            KeyLength = KEY_LENGTH,
            Mode = mode,
            Padding = padding,
            Iterations = ITERATIONS,
            Salt = RandomNumberGenerator.GetBytes(SALT_SIZE),
            InitialVector = iv,
            Delta = delta,
            OriginalLength = original_length
        };
        byte[] material = DeriveMaterial(password, header);
        byte[] key = material[..KEY_LENGTH];

        try
        {
            long header_start = output.Position;
            FileEnvelope.WriteHeader(output, header);

            SymmetricCipher context = new SymmetricCipher(key, mode, padding, cipher, iv.Length == 0 ? null : iv, delta);
            await context.EncryptAsync(input, output);
            if (input.Length != input.Position || input.Position - input_start != original_length)
                throw new IOException("Размер исходного файла изменился во время шифрования");

            long ciphertext_end = output.Position;
            output.Position = header_start;
            byte[] tag = await ComputeTag(output, ciphertext_end - header_start, material.AsMemory(KEY_LENGTH));
            await output.WriteAsync(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(material);
        }
    }

    public static async Task Decrypt(Stream input, FileHeader header, string output_path, string password)
    {
        if (header.Iterations > MAX_ITERATIONS) throw new InvalidDataException("Слишком много итераций PBKDF2 в заголовке KP23");

        ISymmetricCipher cipher = CipherFactory.Create(header.Algorithm, header.WordSize, header.Rounds);
        int padding_length = 0;
        if (NeedsPadding(header.Mode))
        {
            padding_length = cipher.BlockSize - (int)(header.OriginalLength % cipher.BlockSize);
            if (header.Padding == PaddingMode.ZEROS && padding_length == cipher.BlockSize) padding_length = 0;
        }

        bool authenticated = header.Version == FileEnvelope.AUTHENTICATED_VERSION;
        long payload_start = input.Position;
        long tag_start = input.Length - (authenticated ? TAG_SIZE : 0);
        long payload_length = tag_start - payload_start;
        if (payload_length < 0 || payload_length - header.OriginalLength != padding_length)
            throw new InvalidDataException("Размер шифротекста не соответствует заголовку KP23");

        byte[] material = DeriveMaterial(password, header);
        byte[] key = material[..header.KeyLength];
        try
        {
            if (authenticated)
            {
                input.Position = 0;
                byte[] tag = await ComputeTag(input, tag_start, material.AsMemory(header.KeyLength));
                byte[] stored_tag = new byte[TAG_SIZE];
                await input.ReadExactlyAsync(stored_tag);
                if (!CryptographicOperations.FixedTimeEquals(tag, stored_tag))
                    throw new InvalidDataException("Неверный пароль файла или контейнер KP23 повреждён");
                input.Position = payload_start;
            }
            else if (!CryptographicOperations.FixedTimeEquals(material.AsSpan(header.KeyLength), header.PasswordCheck))
            {
                throw new InvalidDataException("Неверный пароль файла");
            }

            byte[]? iv = header.InitialVector.Length == 0 ? null : header.InitialVector;
            SymmetricCipher context = new SymmetricCipher(key, header.Mode, header.Padding, cipher, iv, header.Delta);
            int? zero_padding_length = header.Padding == PaddingMode.ZEROS ? padding_length : null;
            await SaveDecryptedFile(input, output_path, header.OriginalLength, context, zero_padding_length, payload_length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(material);
        }
    }

    private static async Task SaveDecryptedFile(Stream input, string output_path, long original_length, SymmetricCipher context, int? zero_padding_length, long payload_length)
    {
        string directory = Path.GetDirectoryName(output_path)!;
        string temporary_path = Path.Combine(directory, $".kursach-{Guid.NewGuid():N}.tmp");
        FileStreamOptions options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        FileStream output = new FileStream(temporary_path, options);
        try
        {
            await using (output)
            {
                try
                {
                    await context.DecryptAsync(input, output, zero_padding_length, payload_length);
                }
                catch (ArgumentException ex)
                {
                    throw new InvalidDataException("Шифротекст или набивка повреждены", ex);
                }
                if (output.Length != original_length)
                    throw new InvalidDataException("Размер расшифрованного файла не соответствует заголовку KP23");
            }

            File.Move(temporary_path, output_path, overwrite: false);
        }
        finally
        {
            File.Delete(temporary_path);
        }
    }
}

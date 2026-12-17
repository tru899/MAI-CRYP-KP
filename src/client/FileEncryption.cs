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
    private const int PASSWORD_CHECK_SIZE = 32;

    public static bool NeedsPadding(EncryptionMode mode) =>
        mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC;

    private static byte[] DeriveMaterial(string password, byte[] salt, int iterations, int key_length) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, key_length + PASSWORD_CHECK_SIZE);

    public static async Task Encrypt(Stream input, Stream output, CipherAlgorithm algorithm, EncryptionMode mode, PaddingMode padding, string password)
    {
        if (!input.CanSeek) throw new InvalidDataException("Выбери обычный файл для загрузки");
        long original_length = input.Length;

        byte word_size = algorithm == CipherAlgorithm.RC5 ? (byte)32 : (byte)0;
        byte rounds = algorithm == CipherAlgorithm.RC5 ? (byte)12 : (byte)0;
        ISymmetricCipher cipher = CipherFactory.Create(algorithm, word_size, rounds);
        byte[] iv = mode == EncryptionMode.ECB ? [] : RandomNumberGenerator.GetBytes(cipher.BlockSize);
        long delta = mode == EncryptionMode.RD ? RandomNumberGenerator.GetInt32(1, int.MaxValue) | 1 : 0;
        byte[] salt = RandomNumberGenerator.GetBytes(SALT_SIZE);
        byte[] material = DeriveMaterial(password, salt, ITERATIONS, KEY_LENGTH);
        byte[] key = material[..KEY_LENGTH];

        try
        {
            FileHeader header = new FileHeader
            {
                Algorithm = algorithm,
                WordSize = word_size,
                Rounds = rounds,
                KeyLength = KEY_LENGTH,
                Mode = mode,
                Padding = padding,
                Iterations = ITERATIONS,
                Salt = salt,
                PasswordCheck = material[KEY_LENGTH..],
                InitialVector = iv,
                Delta = delta,
                OriginalLength = original_length
            };
            FileEnvelope.WriteHeader(output, header);

            SymmetricCipher context = new SymmetricCipher(key, mode, padding, cipher, iv.Length == 0 ? null : iv, delta);
            await context.EncryptAsync(input, output);
            if (input.Position != original_length) throw new IOException("Размер исходного файла изменился во время шифрования");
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

        long payload_length = input.Length - input.Position;
        if (payload_length - header.OriginalLength != padding_length)
            throw new InvalidDataException("Размер шифротекста не соответствует заголовку KP23");

        byte[] material = DeriveMaterial(password, header.Salt, header.Iterations, header.KeyLength);
        byte[] key = material[..header.KeyLength];
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(material.AsSpan(header.KeyLength), header.PasswordCheck))
                throw new InvalidDataException("Неверный пароль файла");

            byte[]? iv = header.InitialVector.Length == 0 ? null : header.InitialVector;
            SymmetricCipher context = new SymmetricCipher(key, header.Mode, header.Padding, cipher, iv, header.Delta);
            int? zero_padding_length = header.Padding == PaddingMode.ZEROS ? padding_length : null;
            await SaveDecryptedFile(input, output_path, header.OriginalLength, context, zero_padding_length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(material);
        }
    }

    private static async Task SaveDecryptedFile(Stream input, string output_path, long original_length, SymmetricCipher context, int? zero_padding_length)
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
                    await context.DecryptAsync(input, output, zero_padding_length);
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

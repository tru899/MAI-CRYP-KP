using System.Text;

namespace crypto_context;

public class FileHeader
{
    public byte Version { get; init; } = FileEnvelope.AUTHENTICATED_VERSION;
    public CipherAlgorithm Algorithm { get; init; }
    public byte WordSize { get; init; }
    public byte Rounds { get; init; }
    public byte KeyLength { get; init; }
    public EncryptionMode Mode { get; init; }
    public PaddingMode Padding { get; init; }
    public int Iterations { get; init; }
    public byte[] Salt { get; init; } = [];
    public byte[] PasswordCheck { get; init; } = [];
    public byte[] InitialVector { get; init; } = [];
    public long Delta { get; init; }
    public long OriginalLength { get; init; }
}

public static class FileEnvelope
{
    private static readonly byte[] MAGIC = Encoding.ASCII.GetBytes("KP23");
    public const byte LEGACY_VERSION = 2;
    public const byte AUTHENTICATED_VERSION = 3;
    private const int SALT_SIZE = 16;
    private const int PASSWORD_CHECK_SIZE = 32;

    public static void WriteHeader(Stream output, FileHeader header)
    {
        if (output == null) throw new ArgumentNullException(nameof(output));
        if (header == null) throw new ArgumentNullException(nameof(header));

        int iv_length = GetIVLength(header.Algorithm, header.WordSize, header.Rounds, header.Mode);
        if (header.InitialVector == null || header.InitialVector.Length != iv_length) throw new InvalidDataException("wrong IV length");
        CheckHeader(header);
        byte[] step = header.Mode == EncryptionMode.RD ? DeltaToBytes(header.Delta, iv_length) : [];

        using BinaryWriter writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        writer.Write(MAGIC);
        writer.Write(header.Version);
        writer.Write((byte)header.Algorithm);
        writer.Write(header.WordSize);
        writer.Write(header.Rounds);
        writer.Write(header.KeyLength);
        writer.Write((byte)header.Mode);
        writer.Write((byte)header.Padding);
        writer.Write((byte)(iv_length + step.Length));
        writer.Write(header.Iterations);
        writer.Write(header.Salt);
        if (header.Version == LEGACY_VERSION) writer.Write(header.PasswordCheck);
        writer.Write(header.InitialVector);
        writer.Write(step);
        writer.Write(header.OriginalLength);
    }

    public static FileHeader ReadHeader(Stream input)
    {
        if (input == null) throw new ArgumentNullException(nameof(input));

        using BinaryReader reader = new BinaryReader(input, Encoding.UTF8, leaveOpen: true);
        if (!ReadBytes(reader, MAGIC.Length).SequenceEqual(MAGIC)) throw new InvalidDataException("wrong file signature");
        byte version = reader.ReadByte();
        if (version is not (LEGACY_VERSION or AUTHENTICATED_VERSION)) throw new InvalidDataException("unknown file version");

        CipherAlgorithm algorithm = (CipherAlgorithm)reader.ReadByte();
        byte word_size = reader.ReadByte();
        byte rounds = reader.ReadByte();
        byte key_length = reader.ReadByte();
        EncryptionMode mode = (EncryptionMode)reader.ReadByte();
        PaddingMode padding = (PaddingMode)reader.ReadByte();
        int field_length = reader.ReadByte();
        int iv_length = GetIVLength(algorithm, word_size, rounds, mode);
        if (field_length != (mode == EncryptionMode.RD ? 2 * iv_length : iv_length)) throw new InvalidDataException("wrong IV field length");

        FileHeader header = new FileHeader
        {
            Version = version,
            Algorithm = algorithm,
            WordSize = word_size,
            Rounds = rounds,
            KeyLength = key_length,
            Mode = mode,
            Padding = padding,
            Iterations = reader.ReadInt32(),
            Salt = ReadBytes(reader, SALT_SIZE),
            PasswordCheck = version == LEGACY_VERSION ? ReadBytes(reader, PASSWORD_CHECK_SIZE) : [],
            InitialVector = ReadBytes(reader, iv_length),
            Delta = mode == EncryptionMode.RD ? DeltaFromBytes(ReadBytes(reader, iv_length)) : 0,
            OriginalLength = reader.ReadInt64()
        };
        CheckHeader(header);
        return header;
    }

    private static int GetIVLength(CipherAlgorithm algorithm, byte word_size, byte rounds, EncryptionMode mode)
    {
        if (!Enum.IsDefined(mode)) throw new InvalidDataException("unknown encryption mode");
        try
        {
            ISymmetricCipher cipher = CipherFactory.Create(algorithm, word_size, rounds);
            return mode == EncryptionMode.ECB ? 0 : cipher.BlockSize;
        }
        catch (ArgumentException ex)
        {
            throw new InvalidDataException("invalid cipher parameters", ex);
        }
    }

    private static void CheckHeader(FileHeader header)
    {
        if (header.Version is not (LEGACY_VERSION or AUTHENTICATED_VERSION)) throw new InvalidDataException("unknown file version");
        if (!Enum.IsDefined(header.Padding)) throw new InvalidDataException("unknown padding mode");
        if (header.Algorithm == CipherAlgorithm.MAGENTA && header.KeyLength is not (16 or 24 or 32))
            throw new InvalidDataException("magenta key must be 16, 24 or 32 bytes");

        if (header.Iterations <= 0) throw new InvalidDataException("iterations must be positive");
        if (header.Salt == null || header.Salt.Length != SALT_SIZE) throw new InvalidDataException("wrong salt length");
        int check_size = header.Version == LEGACY_VERSION ? PASSWORD_CHECK_SIZE : 0;
        if (header.PasswordCheck == null || header.PasswordCheck.Length != check_size) throw new InvalidDataException("wrong password check length");
        if (header.OriginalLength < 0) throw new InvalidDataException("negative original length");

        if (header.Mode == EncryptionMode.RD)
        {
            if (header.Delta <= 0 || header.Delta % 2 == 0) throw new InvalidDataException("delta must be positive and odd");
        }
        else if (header.Delta != 0) throw new InvalidDataException("delta is only used in RD");
    }

    private static byte[] ReadBytes(BinaryReader reader, int size)
    {
        byte[] data = reader.ReadBytes(size);
        if (data.Length != size) throw new EndOfStreamException("incomplete file header");
        return data;
    }

    private static byte[] DeltaToBytes(long delta, int size)
    {
        byte[] data = new byte[size];
        for (int i = size - 1; i >= 0; i--)
        {
            data[i] = (byte)(delta & 0xFF);
            delta >>= 8;
        }
        if (delta != 0) throw new InvalidDataException("delta does not fit in a block");
        return data;
    }

    private static long DeltaFromBytes(byte[] data)
    {
        long delta = 0;
        foreach (byte value in data)
        {
            if (delta > (long.MaxValue >> 8)) throw new InvalidDataException("delta is too large");
            delta = (delta << 8) | value;
        }
        return delta;
    }
}

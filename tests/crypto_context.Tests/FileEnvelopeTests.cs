namespace crypto_context.Tests;

public class FileEnvelopeTests
{
    private const string RD_HEADER =
        "4B5032330201200C10060010C0270900" +
        "000102030405060708090A0B0C0D0E0F" +
        "101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F" +
        "303132333435363700000000010203050807060504030201";

    private static FileHeader CreateHeader(CipherAlgorithm algorithm = CipherAlgorithm.RC5,
        byte word_size = 32, byte rounds = 12, byte key_length = 16, EncryptionMode mode = EncryptionMode.RD,
        PaddingMode padding = PaddingMode.ZEROS, long delta = 0x01020305, long length = 0x0102030405060708,
        int salt_size = 16, int check_size = 32, int? iv_size = null, byte version = FileEnvelope.LEGACY_VERSION)
    {
        int block_size = algorithm == CipherAlgorithm.MAGENTA ? 16 : word_size / 4;
        int iv_length = iv_size ?? (mode == EncryptionMode.ECB ? 0 : block_size);
        return new FileHeader
        {
            Version = version,
            Algorithm = algorithm,
            WordSize = word_size,
            Rounds = rounds,
            KeyLength = key_length,
            Mode = mode,
            Padding = padding,
            Iterations = 600000,
            Salt = [.. Enumerable.Range(0, salt_size).Select(i => (byte)i)],
            PasswordCheck = [.. Enumerable.Range(16, check_size).Select(i => (byte)i)],
            InitialVector = [.. Enumerable.Range(48, iv_length).Select(i => (byte)i)],
            Delta = delta,
            OriginalLength = length
        };
    }

    private static void CheckFields(FileHeader expected, FileHeader actual)
    {
        Assert.Equal(expected.Version, actual.Version);
        Assert.Equal(expected.Algorithm, actual.Algorithm);
        Assert.Equal(expected.WordSize, actual.WordSize);
        Assert.Equal(expected.Rounds, actual.Rounds);
        Assert.Equal(expected.KeyLength, actual.KeyLength);
        Assert.Equal(expected.Mode, actual.Mode);
        Assert.Equal(expected.Padding, actual.Padding);
        Assert.Equal(expected.Iterations, actual.Iterations);
        Assert.Equal(expected.Salt, actual.Salt);
        Assert.Equal(expected.PasswordCheck, actual.PasswordCheck);
        Assert.Equal(expected.InitialVector, actual.InitialVector);
        Assert.Equal(expected.Delta, actual.Delta);
        Assert.Equal(expected.OriginalLength, actual.OriginalLength);
    }

    [Fact]
    public void WriteHeader_KnownBytes()
    {
        using MemoryStream output = new MemoryStream();
        FileEnvelope.WriteHeader(output, CreateHeader());

        Assert.Equal(RD_HEADER, Convert.ToHexString(output.ToArray()));
        output.WriteByte(0xFF);
        Assert.Equal(89, output.Length);
    }

    [Fact]
    public void V3Header_OmitsLegacyPasswordCheck()
    {
        FileHeader header = CreateHeader(check_size: 0, version: FileEnvelope.AUTHENTICATED_VERSION);
        string expected = RD_HEADER[..8] + "03" + RD_HEADER[10..64] + RD_HEADER[128..];
        using MemoryStream output = new MemoryStream();
        FileEnvelope.WriteHeader(output, header);
        Assert.Equal(expected, Convert.ToHexString(output.ToArray()));

        output.WriteByte(0xCA);
        output.Position = 0;
        CheckFields(header, FileEnvelope.ReadHeader(output));
        Assert.Equal(0xCA, output.ReadByte());
    }

    private class ShortReads : MemoryStream
    {
        public ShortReads(byte[] data) : base(data) { }
        public override bool CanSeek => false;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(count, 2));
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, 2)]);
    }

    [Fact]
    public void ReadHeader_LeavesCiphertextInStream()
    {
        using ShortReads input = new ShortReads(Convert.FromHexString(RD_HEADER + "CAFE"));

        CheckFields(CreateHeader(), FileEnvelope.ReadHeader(input));
        Assert.Equal(0xCA, input.ReadByte());
        Assert.Equal(0xFE, input.ReadByte());
    }

    [Fact]
    public void FileHeader_KeepsOriginalLengthWithZeros()
    {
        SymmetricCipher context = new SymmetricCipher(new byte[16], EncryptionMode.ECB, PaddingMode.ZEROS, new Rc5());
        byte[] plain = [0x41, 0];
        byte[] encrypted = context.Encrypt(plain);
        Assert.Equal(context.Encrypt([0x41]), encrypted);

        FileHeader header = CreateHeader(mode: EncryptionMode.ECB, delta: 0, length: plain.Length);
        string path = Path.GetTempFileName();
        try
        {
            using (FileStream output = File.Create(path))
            {
                FileEnvelope.WriteHeader(output, header);
                output.Write(encrypted);
            }

            using FileStream input = File.OpenRead(path);
            Assert.Equal(plain.Length, FileEnvelope.ReadHeader(input).OriginalLength);
            byte[] block = new byte[encrypted.Length];
            input.ReadExactly(block);
            Assert.Equal(encrypted, block);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(CipherAlgorithm.RC5, 16, 0, 0, 0, (long)uint.MaxValue)]
    [InlineData(CipherAlgorithm.RC5, 32, 12, 16, 1, long.MaxValue)]
    [InlineData(CipherAlgorithm.RC5, 64, 255, 255, long.MaxValue, long.MaxValue)]
    [InlineData(CipherAlgorithm.MAGENTA, 0, 0, 16, 0, 1)]
    [InlineData(CipherAlgorithm.MAGENTA, 0, 0, 24, 1, 3)]
    [InlineData(CipherAlgorithm.MAGENTA, 0, 0, 32, long.MaxValue, long.MaxValue)]
    public void Header_RoundTrip(CipherAlgorithm algorithm, byte word_size, byte rounds, byte key_length, long length, long delta)
    {
        foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
        foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
        {
            FileHeader header = CreateHeader(algorithm, word_size, rounds, key_length, mode, padding,
                mode == EncryptionMode.RD ? delta : 0, length);
            using MemoryStream stream = new MemoryStream();

            FileEnvelope.WriteHeader(stream, header);
            int iv_length = header.InitialVector.Length;
            Assert.Equal(72 + iv_length + (mode == EncryptionMode.RD ? iv_length : 0), stream.Length);

            stream.Position = 0;
            CheckFields(header, FileEnvelope.ReadHeader(stream));
            Assert.Equal(-1, stream.ReadByte());
        }
    }

    [Fact]
    public void ReadHeader_TruncatedAtEveryByte()
    {
        byte[] bytes = Convert.FromHexString(RD_HEADER);
        for (int length = 0; length < bytes.Length; length++)
        {
            using MemoryStream stream = new MemoryStream(bytes[..length]);
            Assert.Throws<EndOfStreamException>(() => FileEnvelope.ReadHeader(stream));
        }
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(4, 1)]
    [InlineData(4, 255)]
    [InlineData(5, 3)]
    [InlineData(6, 8)]
    [InlineData(9, 7)]
    [InlineData(10, 255)]
    [InlineData(11, 8)]
    [InlineData(11, 255)]
    [InlineData(15, 128)]
    [InlineData(72, 128)]
    [InlineData(79, 4)]
    [InlineData(87, 128)]
    public void ReadHeader_InvalidField(int offset, byte value)
    {
        byte[] bytes = Convert.FromHexString(RD_HEADER);
        bytes[offset] = value;
        using MemoryStream input = new MemoryStream(bytes);

        Assert.Throws<InvalidDataException>(() => FileEnvelope.ReadHeader(input));
    }

    [Fact]
    public void WriteHeader_InvalidFieldsLeaveStreamEmpty()
    {
        FileHeader[] invalid =
        [
            CreateHeader(algorithm: (CipherAlgorithm)255),
            CreateHeader(word_size: 24),
            CreateHeader(algorithm: CipherAlgorithm.MAGENTA, word_size: 0, rounds: 1),
            CreateHeader(algorithm: CipherAlgorithm.MAGENTA, word_size: 0, rounds: 0, key_length: 17),
            CreateHeader(mode: (EncryptionMode)255),
            CreateHeader(padding: (PaddingMode)256),
            CreateHeader(iv_size: 7),
            CreateHeader(mode: EncryptionMode.ECB, iv_size: 8, delta: 0),
            CreateHeader(salt_size: 15),
            CreateHeader(check_size: 33),
            CreateHeader(delta: 0),
            CreateHeader(delta: 2),
            CreateHeader(word_size: 16, delta: 0x100000001),
            CreateHeader(mode: EncryptionMode.CBC, delta: 1),
            CreateHeader(length: -1)
        ];
        using MemoryStream output = new MemoryStream();
        foreach (FileHeader header in invalid)
        {
            Assert.Throws<InvalidDataException>(() => FileEnvelope.WriteHeader(output, header));
            Assert.Equal(0, output.Length);
        }
    }
}

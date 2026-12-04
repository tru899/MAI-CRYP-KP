namespace crypto_context.Tests;

public class ContextTests
{
    private static readonly byte[] KEY = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
    private const long DELTA = 3;
    private const int CHUNK_BLOCKS = 65536;

    public static TheoryData<bool, EncryptionMode, PaddingMode> ModesAndPaddings()
    {
        TheoryData<bool, EncryptionMode, PaddingMode> cases = new();
        foreach (bool use_magenta in new[] { false, true })
        foreach (EncryptionMode mode in Enum.GetValues<EncryptionMode>())
        foreach (PaddingMode padding in Enum.GetValues<PaddingMode>())
        {
            cases.Add(use_magenta, mode, padding);
        }
        return cases;
    }

    [Theory]
    [MemberData(nameof(ModesAndPaddings))]
    public void Context_RoundTrip(bool use_magenta, EncryptionMode mode, PaddingMode padding)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        int block_size = cipher.BlockSize;
        byte[] iv = new byte[block_size];
        SymmetricCipher context = new SymmetricCipher(KEY, mode, padding, cipher, iv, DELTA);
        bool padded = mode is EncryptionMode.ECB or EncryptionMode.CBC or EncryptionMode.PCBC;

        for (int length = 0; length <= 2 * block_size + 1; length++)
        {
            byte[] plain = new byte[length];
            for (int i = 1; i < length; i += 2) plain[i] = 0xFF;
            if (length > 0 && padded && padding == PaddingMode.ZEROS) plain[^1] = 0xFF;

            int expected_length = length;
            if (padded && (length % block_size != 0 || padding != PaddingMode.ZEROS))
            {
                expected_length += block_size - length % block_size;
            }
            byte[] encrypted = context.Encrypt(plain);
            Assert.Equal(expected_length, encrypted.Length);
            Assert.Equal(plain, context.Decrypt(encrypted));
        }
    }

    [Theory]
    [InlineData(EncryptionMode.ECB, "C8D3B3C486700CFA4F7741D5A16FA1596136FCAAC30E5711")]
    [InlineData(EncryptionMode.CBC, "693DFA8E351F6F0556BFE20C18A3DDA529BC051E42AA51C5")]
    [InlineData(EncryptionMode.PCBC, "693DFA8E351F6F05B3FDB8EB42706E6D85061E4F465A9278")]
    [InlineData(EncryptionMode.CFB, "B601B8C871AB2F74A83A6E80D7CCA9637E69D1C0B432FCAE")]
    [InlineData(EncryptionMode.OFB, "B601B8C871AB2F74C375443EF4E6F64D8A270C98711DB897")]
    [InlineData(EncryptionMode.CTR, "B601B8C871AB2F7484DAE2D070BA9DD3A04E75FE1D06A3B5")]
    [InlineData(EncryptionMode.RD, "B601B8C871AB2F74FEEFD2C2CA43418B48C6D67544E4C9BF")]
    public void Mode_ThreeBlocks(EncryptionMode mode, string expected)
    {
        byte[] iv = Convert.FromHexString("FFFFFFFFFFFFFFFE");
        byte[] plain = Convert.FromHexString("000102030405060708090A0B0C0D0E0F1011121314151617");
        SymmetricCipher context = new SymmetricCipher(KEY, mode, PaddingMode.ZEROS, new Rc5(), iv, DELTA);

        Assert.Equal(expected, Convert.ToHexString(context.Encrypt(plain)));
        Assert.Equal(plain, context.Decrypt(Convert.FromHexString(expected)));
    }

    [Fact]
    public void Cbc_Pkcs7Reference()
    {
        byte[] plain = Convert.FromHexString("FFFFFFFFFFFFFFFF");
        byte[] cipher = Convert.FromHexString("7875DBF6738C64788F34C3C681C99695");
        SymmetricCipher context = new SymmetricCipher([1, 2, 3, 4, 5], EncryptionMode.CBC, PaddingMode.PKCS7, new Rc5(32, 8), new byte[8]);

        Assert.Equal(cipher, context.Encrypt(plain));
        Assert.Equal(plain, context.Decrypt(cipher));
    }

    [Theory]
    [InlineData(PaddingMode.ZEROS)]
    [InlineData(PaddingMode.ANSIX923)]
    [InlineData(PaddingMode.PKCS7)]
    [InlineData(PaddingMode.ISO10126)]
    public void Padding_Bytes(PaddingMode padding)
    {
        Rc5 rc5 = new Rc5();
        SymmetricCipher context = new SymmetricCipher(KEY, EncryptionMode.ECB, padding, rc5);
        byte[] plain = [0xAB, 0, 0xCD];
        byte[] padded = rc5.Decrypt(context.Encrypt(plain));

        Assert.Equal(plain, padded[..3]);
        if (padding == PaddingMode.ZEROS) Assert.Equal(new byte[5], padded[3..]);
        if (padding == PaddingMode.ANSIX923) Assert.Equal([0, 0, 0, 0, 5], padded[3..]);
        if (padding == PaddingMode.PKCS7) Assert.Equal([5, 5, 5, 5, 5], padded[3..]);
        if (padding == PaddingMode.ISO10126) Assert.Equal(5, padded[^1]);
    }

    [Fact]
    public void Zeros_TrailingZeroHasSameCiphertext()
    {
        SymmetricCipher context = new SymmetricCipher(KEY, EncryptionMode.ECB, PaddingMode.ZEROS, new Rc5());
        byte[] encrypted = context.Encrypt([0x41, 0]);

        Assert.Equal(context.Encrypt([0x41]), encrypted);
        Assert.Equal([0x41], context.Decrypt(encrypted));
    }

    [Fact]
    public void Rd_OffsetExceedsLong()
    {
        Rc5 rc5 = new Rc5(64);
        SymmetricCipher context = new SymmetricCipher(KEY, EncryptionMode.RD, PaddingMode.ZEROS, rc5, new byte[16], long.MaxValue);
        byte[] third_counter = Convert.FromHexString("0000000000000000FFFFFFFFFFFFFFFE");

        byte[] encrypted = context.Encrypt(new byte[3 * rc5.BlockSize]);
        Assert.Equal(rc5.Encrypt(third_counter), encrypted[(2 * rc5.BlockSize)..]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Async_MatchesSync(bool use_magenta)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        SymmetricCipher context = new SymmetricCipher(KEY, EncryptionMode.CBC, PaddingMode.PKCS7, cipher, new byte[cipher.BlockSize]);
        byte[] plain = [0, 1, 2, 0xFF, 0];

        byte[] encrypted = await context.EncryptAsync(plain);
        Assert.Equal(context.Encrypt(plain), encrypted);
        Assert.Equal(plain, await context.DecryptAsync(encrypted));
    }

    [Theory]
    [InlineData(EncryptionMode.ECB)]
    [InlineData(EncryptionMode.CBC)]
    [InlineData(EncryptionMode.PCBC)]
    [InlineData(EncryptionMode.CFB)]
    [InlineData(EncryptionMode.OFB)]
    [InlineData(EncryptionMode.CTR)]
    [InlineData(EncryptionMode.RD)]
    public async Task File_ChunkBoundaries(EncryptionMode mode)
    {
        Rc5 rc5 = new Rc5(16);
        int chunk = CHUNK_BLOCKS * rc5.BlockSize;
        SymmetricCipher context = new SymmetricCipher(KEY, mode, PaddingMode.PKCS7, rc5, new byte[rc5.BlockSize], DELTA);

        foreach (int length in new[] { 0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk + 3 })
        {
            byte[] plain = new byte[length];
            new Random(length).NextBytes(plain);
            await CheckFile(context, plain);
        }
    }

    [Fact]
    public async Task Magenta_BinaryFile()
    {
        byte[] plain = [0xFF, 0, 0x80, 7, 0];
        SymmetricCipher context = new SymmetricCipher(KEY, EncryptionMode.CBC, PaddingMode.PKCS7, new Magenta(), new byte[16]);

        await CheckFile(context, plain);
    }

    private static async Task CheckFile(SymmetricCipher context, byte[] plain)
    {
        DirectoryInfo folder = Directory.CreateTempSubdirectory();
        string input = Path.Combine(folder.FullName, "input.bin");
        string encrypted = Path.Combine(folder.FullName, "encrypted.bin");
        string decrypted = Path.Combine(folder.FullName, "decrypted.bin");
        try
        {
            await File.WriteAllBytesAsync(input, plain);
            await context.EncryptAsync(input, encrypted);
            Assert.Equal(context.Encrypt(plain), await File.ReadAllBytesAsync(encrypted));
            await context.DecryptAsync(encrypted, decrypted);
            Assert.Equal(plain, await File.ReadAllBytesAsync(decrypted));
        }
        finally
        {
            folder.Delete(true);
        }
    }
}

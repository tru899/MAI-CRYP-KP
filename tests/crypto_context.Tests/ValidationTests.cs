namespace crypto_context.Tests;

public class ValidationTests
{
    [Theory]
    [InlineData(0, 12)]
    [InlineData(8, 12)]
    [InlineData(33, 12)]
    [InlineData(128, 12)]
    [InlineData(32, -1)]
    [InlineData(32, 256)]
    public void Rc5_WrongParameters(int word_size, int rounds)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Rc5(word_size, rounds));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(23)]
    [InlineData(25)]
    [InlineData(31)]
    [InlineData(33)]
    public void Magenta_WrongKeyLength(int length)
    {
        Assert.Throws<ArgumentException>(() => new Magenta().SetKey(new byte[length]));
    }

    [Fact]
    public void Rc5_KeyTooLong()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Rc5().SetKey(new byte[256]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NullKey_Throws(bool use_magenta)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        Assert.Throws<ArgumentNullException>(() => cipher.SetKey(null!));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void BlockWithoutKey_Throws(bool use_magenta, bool encrypt)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        Func<byte[], byte[]> transform = encrypt ? cipher.Encrypt : cipher.Decrypt;

        Assert.Throws<InvalidOperationException>(() => transform(new byte[cipher.BlockSize]));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void NullBlock_Throws(bool use_magenta, bool encrypt)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        cipher.SetKey(new byte[16]);
        Func<byte[], byte[]> transform = encrypt ? cipher.Encrypt : cipher.Decrypt;

        Assert.Throws<ArgumentNullException>(() => transform(null!));
    }

    public static TheoryData<bool, bool, int> WrongBlockLengths()
    {
        TheoryData<bool, bool, int> cases = new();
        foreach (bool use_magenta in new[] { false, true })
        foreach (bool encrypt in new[] { false, true })
        {
            int block_size = use_magenta ? 16 : 8;
            foreach (int length in new[] { 0, block_size - 1, block_size + 1, 2 * block_size })
            {
                cases.Add(use_magenta, encrypt, length);
            }
        }
        return cases;
    }

    [Theory]
    [MemberData(nameof(WrongBlockLengths))]
    public void WrongBlockLength_Throws(bool use_magenta, bool encrypt, int length)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        cipher.SetKey(new byte[16]);
        Func<byte[], byte[]> transform = encrypt ? cipher.Encrypt : cipher.Decrypt;

        Assert.ThrowsAny<ArgumentException>(() => transform(new byte[length]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SetKey_ReplacesPreviousSchedule(bool use_magenta)
    {
        ISymmetricCipher cipher = use_magenta ? new Magenta() : new Rc5();
        ISymmetricCipher fresh = use_magenta ? new Magenta() : new Rc5();
        byte[] first_key = new byte[16];
        byte[] second_key = new byte[24];
        second_key[0] = 0xFF;
        byte[] plain = new byte[cipher.BlockSize];

        cipher.SetKey(first_key);
        byte[] first = cipher.Encrypt(plain);
        cipher.SetKey(second_key);
        fresh.SetKey(second_key);
        byte[] second = fresh.Encrypt(plain);
        Assert.NotEqual(first, second);
        Assert.Equal(second, cipher.Encrypt(plain));
        Assert.Equal(plain, cipher.Decrypt(second));
        cipher.SetKey(first_key);
        Assert.Equal(first, cipher.Encrypt(plain));
    }

    [Fact]
    public void Context_WrongArguments()
    {
        Rc5 rc5 = new Rc5();
        PaddingMode padding = PaddingMode.PKCS7;
        Assert.Throws<ArgumentNullException>(() => new SymmetricCipher(null!, EncryptionMode.ECB, padding, rc5));
        Assert.Throws<ArgumentNullException>(() => new SymmetricCipher([], EncryptionMode.ECB, padding, null!));
        Assert.Throws<ArgumentException>(() => new SymmetricCipher([], (EncryptionMode)99, padding, rc5));
        Assert.Throws<ArgumentException>(() => new SymmetricCipher([], EncryptionMode.ECB, (PaddingMode)99, rc5));

        SymmetricCipher context = new SymmetricCipher([], EncryptionMode.ECB, padding, rc5);
        Assert.Throws<ArgumentNullException>(() => context.Encrypt(null!));
        Assert.Throws<ArgumentNullException>(() => context.Decrypt(null!));
    }

    [Theory]
    [InlineData(EncryptionMode.CBC)]
    [InlineData(EncryptionMode.PCBC)]
    [InlineData(EncryptionMode.CFB)]
    [InlineData(EncryptionMode.OFB)]
    [InlineData(EncryptionMode.CTR)]
    [InlineData(EncryptionMode.RD)]
    public void WrongIv_Throws(EncryptionMode mode)
    {
        Rc5 rc5 = new Rc5();
        foreach (byte[]? iv in new byte[]?[] { null, [], new byte[7], new byte[9] })
        {
            Assert.ThrowsAny<ArgumentException>(() => new SymmetricCipher([], mode, PaddingMode.PKCS7, rc5, iv, 1));
        }
    }

    [Fact]
    public void Rd_WrongStep()
    {
        Rc5 rc5 = new Rc5();
        byte[] iv = new byte[rc5.BlockSize];
        foreach (object[] param in new object[][] { [], [0], [-1], [2], ["wrong"] })
        {
            Assert.Throws<ArgumentException>(() => new SymmetricCipher([], EncryptionMode.RD, PaddingMode.ZEROS, rc5, iv, param));
        }
    }

    [Fact]
    public void Rd_FractionalStep_Throws()
    {
        Assert.Throws<ArgumentException>(() => new SymmetricCipher([], EncryptionMode.RD, PaddingMode.ZEROS, new Rc5(), new byte[8], 3.25));
    }

    [Theory]
    [InlineData(-2)]
    [InlineData(0)]
    [InlineData(3)]
    public void Feistel_WrongBlockSize(int block_size)
    {
        Assert.Throws<ArgumentException>(() => new FeistelNetwork(new MagentaKeyExpansion(), new MagentaRoundFunction(), block_size));
    }

    [Theory]
    [InlineData(EncryptionMode.ECB)]
    [InlineData(EncryptionMode.CBC)]
    [InlineData(EncryptionMode.PCBC)]
    public void PartialCipherBlock_Throws(EncryptionMode mode)
    {
        SymmetricCipher context = new SymmetricCipher([], mode, PaddingMode.PKCS7, new Rc5(), new byte[8]);
        foreach (int length in new[] { 1, 7, 9 })
        {
            Assert.Throws<ArgumentException>(() => context.Decrypt(new byte[length]));
        }
    }

    [Theory]
    [InlineData(PaddingMode.PKCS7, "1122334455667700")]
    [InlineData(PaddingMode.ANSIX923, "1122334455667709")]
    [InlineData(PaddingMode.PKCS7, "1122334455000303")]
    [InlineData(PaddingMode.ANSIX923, "1122334455010003")]
    [InlineData(PaddingMode.ISO10126, "11223344556677FF")]
    public void InvalidPadding_Throws(PaddingMode padding, string raw)
    {
        Rc5 rc5 = new Rc5();
        SymmetricCipher context = new SymmetricCipher([], EncryptionMode.ECB, padding, rc5);
        byte[] encrypted = rc5.Encrypt(Convert.FromHexString(raw));

        Assert.Throws<ArgumentException>(() => context.Decrypt(encrypted));
    }

    [Theory]
    [InlineData(PaddingMode.PKCS7)]
    [InlineData(PaddingMode.ANSIX923)]
    [InlineData(PaddingMode.ISO10126)]
    public void MissingPaddingBlock_Throws(PaddingMode padding)
    {
        SymmetricCipher context = new SymmetricCipher([], EncryptionMode.ECB, padding, new Rc5());

        Assert.ThrowsAny<ArgumentException>(() => context.Decrypt([]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task File_InvalidPaths(bool encrypt)
    {
        SymmetricCipher context = new SymmetricCipher([], EncryptionMode.ECB, PaddingMode.PKCS7, new Rc5());
        Func<string, string, Task> transform = encrypt ? context.EncryptAsync : context.DecryptAsync;
        DirectoryInfo folder = Directory.CreateTempSubdirectory();
        string input = Path.Combine(folder.FullName, "input.bin");
        string missing = Path.Combine(folder.FullName, "missing.bin");
        try
        {
            await File.WriteAllBytesAsync(input, new byte[] { 1, 2, 3 });
            await Assert.ThrowsAsync<ArgumentException>(() => transform("", input));
            await Assert.ThrowsAsync<ArgumentException>(() => transform(input, ""));
            await Assert.ThrowsAsync<FileNotFoundException>(() => transform(missing, input));
            await Assert.ThrowsAsync<ArgumentException>(() => transform(input, Path.Combine(folder.FullName, ".", "input.bin")));
            Assert.Equal(new byte[] { 1, 2, 3 }, await File.ReadAllBytesAsync(input));
        }
        finally
        {
            folder.Delete(true);
        }
    }
}

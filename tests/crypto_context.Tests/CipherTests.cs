namespace crypto_context.Tests;

public class CipherFactoryTests
{
    [Theory]
    [InlineData(16, 0)]
    [InlineData(32, 12)]
    [InlineData(64, 255)]
    public void Create_Rc5UsesParameters(int word_size, int rounds)
    {
        ISymmetricCipher cipher = CipherFactory.Create((CipherAlgorithm)1, word_size, rounds);
        Rc5 expected = new Rc5(word_size, rounds);
        byte[] key = [1, 2, 3];
        byte[] block = new byte[expected.BlockSize];
        cipher.SetKey(key);
        expected.SetKey(key);

        Assert.IsType<Rc5>(cipher);
        Assert.Equal(expected.BlockSize, cipher.BlockSize);
        Assert.Equal(expected.Encrypt(block), cipher.Encrypt(block));
    }

    [Fact]
    public void Create_MagentaUsesItsOwnRounds()
    {
        ISymmetricCipher cipher = CipherFactory.Create((CipherAlgorithm)2, 0, 0);
        cipher.SetKey(Convert.FromHexString("FFFEFDFCFBFAF9F8F7F6F5F4F3F2F1F0"));
        byte[] plain = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");

        Assert.IsType<Magenta>(cipher);
        Assert.Equal("0909105491F0EF3D363EAE828A504E2B", Convert.ToHexString(cipher.Encrypt(plain)));
    }

    [Theory]
    [InlineData(CipherAlgorithm.RC5, 8, 12)]
    [InlineData(CipherAlgorithm.RC5, 32, -1)]
    [InlineData(CipherAlgorithm.RC5, 32, 256)]
    [InlineData(CipherAlgorithm.MAGENTA, 32, 0)]
    [InlineData(CipherAlgorithm.MAGENTA, 0, 6)]
    [InlineData((CipherAlgorithm)0, 0, 0)]
    [InlineData((CipherAlgorithm)255, 32, 12)]
    public void Create_WrongParameters(CipherAlgorithm algorithm, int word_size, int rounds)
    {
        Assert.ThrowsAny<ArgumentException>(() => CipherFactory.Create(algorithm, word_size, rounds));
    }
}

public class Rc5Tests
{
    [Theory]
    [InlineData(16, 16, "0001020304050607", "00010203", "23A8D72E")]
    [InlineData(32, 12, "00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D")]
    [InlineData(32, 20, "000102030405060708090A0B0C0D0E0F", "0001020304050607", "2A0EDC0E9431FF73")]
    [InlineData(64, 24, "000102030405060708090A0B0C0D0E0F1011121314151617", "000102030405060708090A0B0C0D0E0F", "A46772820EDBCE0235ABEA32AE7178DA")]
    [InlineData(32, 0, "00", "0000000000000000", "7A7BBA4D79111D1E")]
    [InlineData(32, 1, "11", "0000000000000000", "2F759FE7AD86A378")]
    [InlineData(32, 2, "00", "0000000000000000", "DCA2694BF40E0788")]
    [InlineData(32, 12, "0102030405", "FFFFFFFFFFFFFFFF", "97E0787837ED317F")]
    public void KnownVectors(int word_size, int rounds, string key, string plain, string cipher)
    {
        Rc5 rc5 = new Rc5(word_size, rounds);
        rc5.SetKey(Convert.FromHexString(key));

        Assert.Equal(cipher, Convert.ToHexString(rc5.Encrypt(Convert.FromHexString(plain))));
        Assert.Equal(plain, Convert.ToHexString(rc5.Decrypt(Convert.FromHexString(cipher))));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(64)]
    public void Rc5_RoundTrip(int word_size)
    {
        Random random = new Random(word_size);
        int word_bytes = word_size / 8;
        foreach (int rounds in new[] { 0, 1, 12, 255 })
        {
            Rc5 rc5 = new Rc5(word_size, rounds);
            Assert.Equal(word_bytes * 2, rc5.BlockSize);

            foreach (int key_length in new[] { 0, 1, word_bytes - 1, word_bytes, word_bytes + 1, 254, 255 })
            {
                byte[] key = new byte[key_length];
                byte[] block = new byte[rc5.BlockSize];
                random.NextBytes(key);
                random.NextBytes(block);
                rc5.SetKey(key);
                Assert.Equal(block, rc5.Decrypt(rc5.Encrypt(block)));
            }
        }
    }
}

public class MagentaTests
{
    private static string VectorPath(string file) =>
        Path.Combine(AppContext.BaseDirectory, "vectors", "magenta", file);

    [Theory]
    [InlineData("ecb_vk.txt", 576)]
    [InlineData("ecb_vt.txt", 384)]
    [InlineData("ecb_tbl.txt", 3)]
    [InlineData("ecb_int.txt", 3)]
    public void KnownVectors(string file, int expected_count)
    {
        Magenta magenta = new Magenta();
        byte[] plain = [];
        int count = 0;
        foreach (string line in File.ReadLines(VectorPath(file)))
        {
            if (line.StartsWith("KEY=")) magenta.SetKey(Convert.FromHexString(line[4..]));
            if (line.StartsWith("PT=")) plain = Convert.FromHexString(line[3..]);
            if (line.StartsWith("CT="))
            {
                byte[] cipher = Convert.FromHexString(line[3..]);
                Assert.Equal(cipher, magenta.Encrypt(plain));
                Assert.Equal(plain, magenta.Decrypt(cipher));
                count++;
            }
        }
        Assert.Equal(expected_count, count);
    }

    [Fact]
    public void Feistel_IntermediateRounds()
    {
        MagentaKeyExpansion expansion = new MagentaKeyExpansion();
        MagentaRoundFunction function = new MagentaRoundFunction();
        byte[][] round_keys = [];
        byte[] left = [], right = [];
        int round = 0, count = 0;
        bool encrypting = false;

        foreach (string line in File.ReadLines(VectorPath("ecb_int.txt")))
        {
            if (line.StartsWith("KEY=")) round_keys = expansion.GenerateRoundKeys(Convert.FromHexString(line[4..]));
            if (line.StartsWith("PT="))
            {
                byte[] block = Convert.FromHexString(line[3..]);
                left = block[..8];
                right = block[8..];
                round = 0;
                encrypting = true;
            }
            if (encrypting && line.StartsWith('R') && line.Contains('='))
            {
                byte[] next = Bytes.Xor(left, function.Transform(right, round_keys[round]));
                left = right;
                right = next;
                Assert.Equal($"R{round}={Convert.ToHexString([.. left, .. right])}", line);
                round++;
            }
            if (line.StartsWith("CT="))
            {
                Assert.Equal(round_keys.Length, round);
                encrypting = false;
                count++;
            }
        }
        Assert.Equal(3, count);
    }
}

public class FeistelTests
{
    private class Keys : IKeyExpansion
    {
        public byte[][] GenerateRoundKeys(byte[] key) => [.. key.Select(k => new byte[] { k })];
    }

    private class RoundFunction : ICipherTransform
    {
        public byte[] Transform(byte[] block, byte[] key) => [(byte)((block[0] & 0xF0) ^ key[0])];
    }

    [Fact]
    public void Feistel_FinalSwapAndReverseKeys()
    {
        FeistelNetwork network = new FeistelNetwork(new Keys(), new RoundFunction(), 2);
        network.SetKey([0x01, 0x02, 0x03]);

        Assert.Equal([0xC6, 0xAF], network.Encrypt([0xA4, 0xCD]));
        Assert.Equal([0xA4, 0xCD], network.Decrypt([0xC6, 0xAF]));
    }
}

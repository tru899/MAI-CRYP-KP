namespace crypto_context;

public enum CipherAlgorithm : byte {
    RC5 = 1,
    MAGENTA = 2
}

public static class CipherFactory
{
    public static ISymmetricCipher Create(CipherAlgorithm algorithm, int word_size, int rounds)
    {
        if (algorithm == CipherAlgorithm.RC5)
        {
            return new Rc5(word_size, rounds);
        }

        if (algorithm == CipherAlgorithm.MAGENTA)
        {
            if (word_size != 0 || rounds != 0) throw new ArgumentException("word size and rounds must be zero for magenta");
            return new Magenta();
        }

        throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "unknown cipher algorithm");
    }
}

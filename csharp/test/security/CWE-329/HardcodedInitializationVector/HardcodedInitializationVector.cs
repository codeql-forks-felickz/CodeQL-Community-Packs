using System.Security.Cryptography;

public class InitializationVectorExamples
{
    public void Assign(Aes aes, SymmetricAlgorithm algorithm, byte[] iv)
    {
        aes.IV = new byte[16]; // BAD: implicitly zero-filled
        algorithm.IV = new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // BAD: explicitly zero-filled
        aes.IV = new byte[16] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // BAD: explicitly zero-filled

        aes.IV = new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }; // Not all zero, outside this query's scope
        aes.Key = new byte[16]; // Not an IV
        aes.IV = iv; // Not a direct array creation
    }

    public void AssignRandom(Aes aes)
    {
        var iv = new byte[16];
        using (var random = RandomNumberGenerator.Create())
        {
            random.GetBytes(iv);
        }
        aes.IV = iv; // GOOD: generated randomly
    }

    public void AssignUnrelated(Other other)
    {
        other.IV = new byte[16]; // Not a symmetric algorithm
    }

    public class Other
    {
        public byte[] IV { get; set; }
    }
}

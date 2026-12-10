using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

internal static class SseEncrypt
{
    private const string PasswordVariable = "_MULTIEXTRACT_SSE_PASSPHRASE";
    private const byte KdfConfig = 0x11;
    private static readonly byte[] Header = { 0x53, 0x53, 0x45, 0x46, 0x45, 4, 0, KdfConfig };

    public static int Main(string[] args)
    {
        if (args.Length != 2) return 2;
        string password = Environment.GetEnvironmentVariable(PasswordVariable);
        Environment.SetEnvironmentVariable(PasswordVariable, null);
        if (String.IsNullOrEmpty(password)) return 2;
        try
        {
            Encrypt(args[0], args[1], password);
            return 0;
        }
        catch (IOException)
        {
            return 7;
        }
        catch (UnauthorizedAccessException)
        {
            return 7;
        }
    }

    private static void Encrypt(string inputPath, string outputPath, string password)
    {
        var salt = new byte[32];
        var check = new byte[32];
        using (var random = RandomNumberGenerator.Create())
        {
            random.GetBytes(salt);
            random.GetBytes(check);
        }
        const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        for (int i = 0; i < check.Length; i++)
            check[i] = (byte)alphabet[check[i] % alphabet.Length];

        Console.WriteLine("KEY");
        byte[] encoded = SseDecrypt.EncodePassword(password, true);
        byte[] initial = SseDecrypt.Derive(new SkeinDigest(1024, 1024), encoded,
                                           "memorySalt", "memoryInfo", 256);
        var stretched = new byte[256];
        var argon = new Org.BouncyCastle.Crypto.Generators.Argon2BytesGenerator();
        argon.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithSalt(salt).WithIterations(10 << (KdfConfig & 15))
            .WithMemoryAsKB(10240 << (KdfConfig >> 4)).WithParallelism(4).Build());
        argon.GenerateBytes(initial, stretched);
        byte[] key = SseDecrypt.Derive(new Sha3Digest(512), stretched, "encKeySalt", "encKeyInfo", 32);
        byte[] macKey = SseDecrypt.Derive(new Sha3Digest(512), stretched, "authKeySalt", "authKeyInfo", 32);
        byte[] nonce = SseDecrypt.Derive(new Sha3Digest(512), stretched, "nonceSalt", "nonceInfo", 16);
        Array.Clear(encoded, 0, encoded.Length);
        Array.Clear(initial, 0, initial.Length);
        Array.Clear(stretched, 0, stretched.Length);

        var cipher = new SicBlockCipher(new AesEngine());
        cipher.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        var mac = new Blake3Digest();
        mac.Init(Blake3Parameters.Key(macKey));
        Array.Clear(key, 0, key.Length);
        Array.Clear(macKey, 0, macKey.Length);
        mac.BlockUpdate(nonce, 0, nonce.Length);
        mac.BlockUpdate(Header, 0, Header.Length);
        mac.BlockUpdate(salt, 0, salt.Length);

        using (var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                                          65536, FileOptions.SequentialScan))
        using (var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                           65536, FileOptions.SequentialScan))
        {
            output.Write(Header, 0, Header.Length);
            output.Write(salt, 0, salt.Length);
            WriteEncrypted(cipher, mac, output, check, check.Length);
            var buffer = new byte[1024 * 1024];
            var timer = Stopwatch.StartNew();
            long last = 0;
            while (input.Position < input.Length)
            {
                int count = (int)Math.Min(buffer.Length, input.Length - input.Position);
                for (int offset = 0; offset < count;)
                {
                    int read = input.Read(buffer, offset, count - offset);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
                WriteEncrypted(cipher, mac, output, buffer, count);
                long elapsed = timer.ElapsedMilliseconds;
                if (elapsed - last >= 250 || input.Position == input.Length)
                {
                    Console.WriteLine("DATA {0} {1}", input.Position, input.Length);
                    last = elapsed;
                }
            }
            var tag = new byte[32];
            mac.DoFinal(tag, 0);
            output.Write(tag, 0, tag.Length);
        }
    }

    private static void WriteEncrypted(SicBlockCipher cipher, Blake3Digest mac, Stream output,
                                       byte[] buffer, int size)
    {
        int block = cipher.GetBlockSize();
        for (int i = 0; i < size; i += block)
            cipher.ProcessBlock(buffer, i, buffer, i);
        mac.BlockUpdate(buffer, 0, size);
        output.Write(buffer, 0, size);
    }
}

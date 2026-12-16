using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using System.Runtime.InteropServices;

[assembly:DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]

internal static class SseEncrypt
{
    private const string PasswordVariable = "_MULTIEXTRACT_SSE_PASSPHRASE";
    private const byte KdfConfig = 0x11;
    private static readonly byte[] Header = { 0x53, 0x53, 0x45, 0x46, 0x45, 4, 0, KdfConfig };

    public static int Main(string[] args)
    {
        if (args.Length != 2 && args.Length != 4) return 2;
        string password = Environment.GetEnvironmentVariable(PasswordVariable);
        Environment.SetEnvironmentVariable(PasswordVariable, null);
        if (String.IsNullOrEmpty(password)) return 2;
        try
        {
            Encrypt(args, password);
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

    private static void Encrypt(string[] args, string password)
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

        IntPtr state = pack_init(key, nonce, macKey, Header, salt);
        Array.Clear(key, 0, key.Length);
        Array.Clear(macKey, 0, macKey.Length);
        if (state == IntPtr.Zero) throw new IOException();
        try
        {
            using (var output = new FileStream(args[1], FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                               65536, FileOptions.SequentialScan))
            {
                output.Write(Header, 0, Header.Length);
                output.Write(salt, 0, salt.Length);
                WriteEncrypted(state, output, check, check.Length);
                // The optional ZIP header and central directory surround an existing layer.
                // Carry the partial block across file boundaries to keep one CTR stream.
                var paths = args.Length == 2 ? new[] { args[0] } : new[] { args[2], args[0], args[3] };
                long total = 0;
                foreach (string path in paths) total += new FileInfo(path).Length;
                var buffer = new byte[1024 * 1024];
                int used = 0;
                long done = 0, last = 0;
                var timer = Stopwatch.StartNew();
                foreach (string path in paths)
                {
                    using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                                                      65536, FileOptions.SequentialScan))
                    {
                        int n;
                        while ((n = input.Read(buffer, used, buffer.Length - used)) > 0)
                        {
                            used += n;
                            if (used < buffer.Length) continue;
                            WriteEncrypted(state, output, buffer, used);
                            done += used;
                            used = 0;
                            long elapsed = timer.ElapsedMilliseconds;
                            if (elapsed - last >= 150)
                            {
                                Console.WriteLine("DATA {0} {1}", done, total);
                                last = elapsed;
                            }
                        }
                    }
                }
                if (done + used != total) throw new EndOfStreamException();
                if (used != 0) WriteEncrypted(state, output, buffer, used);
                var tag = new byte[32];
                pack_finish(state, tag);
                output.Write(tag, 0, tag.Length);
                Console.WriteLine("DATA {0} {0}", total);
            }
        }
        finally { pack_free(state); }
    }

    private static void WriteEncrypted(IntPtr state, Stream output, byte[] buffer, int size)
    {
        if (size <= 0 || size > buffer.Length || pack_encrypt(state, buffer, size) != 1)
            throw new IOException();
        output.Write(buffer, 0, size);
    }

    private const string Library = "MultiPackAes.dll";
    [DllImport(Library)] private static extern IntPtr pack_init(byte[] key, byte[] nonce, byte[] auth,
                                                                byte[] header, byte[] salt);
    [DllImport(Library)] private static extern int pack_encrypt(IntPtr state, [In,Out] byte[] data, int count);
    [DllImport(Library)] private static extern void pack_finish(IntPtr state, [Out] byte[] tag);
    [DllImport(Library)] private static extern void pack_free(IntPtr state);
}

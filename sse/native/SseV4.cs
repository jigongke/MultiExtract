using System;
using System.Globalization;
using System.IO;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

internal static class SseV4
{
    private const int HeaderSize = 8;
    private const int SaltSize = 32;
    private const int CheckSize = 32;
    private const int TagSize = 32;
    private const int RecoveryTrailerSize = 88;
    private const string PasswordVariable = "_MULTIEXTRACT_SSE_PASSPHRASE";

    public static int Main(string[] args)
    {
        if (args.Length != 2) return 2;
        string password = Environment.GetEnvironmentVariable(PasswordVariable);
        Environment.SetEnvironmentVariable(PasswordVariable, null);
        if (String.IsNullOrEmpty(password)) return 2;

        try
        {
            using (var input = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                return Decrypt(input, args[1], password);
            }
        }
        catch (IOException error)
        {
            Console.Error.WriteLine(error.Message);
            return 7;
        }
    }

    private static int Decrypt(Stream input, string outputPath, string password)
    {
        if (input.Length < HeaderSize + SaltSize + CheckSize + TagSize + 22) return 4;
        byte[] header = Read(input, HeaderSize);
        if (Encoding.ASCII.GetString(header, 0, 5) != "SSEFE" || header[5] != 4 || header[6] != 0)
            return 4;

        var iterations = 10 << (header[7] & 15);
        var memory = 10240 << (header[7] >> 4);
        if (iterations > 2048 || memory > 262144) return 4;

        byte[] salt = Read(input, SaltSize);
        byte[] passwordBytes = EncodePassword(password);
        byte[] initial = Derive(new SkeinDigest(1024, 1024), passwordBytes, "memorySalt", "memoryInfo", 256);
        byte[] stretched = new byte[256];
        var argon = new Argon2BytesGenerator();
        argon.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithSalt(salt).WithIterations(iterations).WithMemoryAsKB(memory).WithParallelism(4).Build());
        argon.GenerateBytes(initial, stretched);
        byte[] aesKey = Derive(new Sha3Digest(512), stretched, "encKeySalt", "encKeyInfo", 32);
        byte[] macKey = Derive(new Sha3Digest(512), stretched, "authKeySalt", "authKeyInfo", 32);
        byte[] nonce = Derive(new Sha3Digest(512), stretched, "nonceSalt", "nonceInfo", 16);

        Array.Clear(passwordBytes, 0, passwordBytes.Length);
        Array.Clear(initial, 0, initial.Length);
        Array.Clear(stretched, 0, stretched.Length);
        var cipher = new SicBlockCipher(new AesEngine());
        cipher.Init(false, new ParametersWithIV(new KeyParameter(aesKey), nonce));
        Array.Clear(aesKey, 0, aesKey.Length);

        byte[] prefix = Read(input, CheckSize);
        byte[] decodedPrefix = new byte[CheckSize];
        cipher.ProcessBlock(prefix, 0, decodedPrefix, 0);
        cipher.ProcessBlock(prefix, 16, decodedPrefix, 16);
        foreach (byte value in decodedPrefix)
        {
            if ((value < 'a' || value > 'z') && (value < '0' || value > '9')) return 3;
        }

        var mac = new Blake3Digest();
        mac.Init(Blake3Parameters.Key(macKey));
        Array.Clear(macKey, 0, macKey.Length);
        foreach (byte[] part in new[] { nonce, header, salt, prefix })
            mac.BlockUpdate(part, 0, part.Length);

        long archiveStart = input.Position;
        long archiveEnd = input.Length - TagSize;
        var ciphertext = new byte[65536];
        while (input.Position < archiveEnd)
        {
            int count = (int)Math.Min(ciphertext.Length, archiveEnd - input.Position);
            Fill(input, ciphertext, count);
            mac.BlockUpdate(ciphertext, 0, count);
        }

        byte[] computed = new byte[TagSize];
        mac.DoFinal(computed, 0);
        if (!Arrays.FixedTimeEquals(computed, Read(input, TagSize))) return 6;

        // An optional plain recovery container participates in the MAC, not the CTR stream.
        archiveEnd = PayloadEnd(input, archiveStart, archiveEnd);
        if (archiveEnd < 0) return 6;

        input.Position = archiveStart;
        var plaintext = new byte[ciphertext.Length];
        using (var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            while (input.Position < archiveEnd)
            {
                int count = (int)Math.Min(ciphertext.Length, archiveEnd - input.Position);
                Fill(input, ciphertext, count);
                for (int offset = 0; offset < count; offset += 16)
                    cipher.ProcessBlock(ciphertext, offset, plaintext, offset);
                output.Write(plaintext, 0, count);
            }
        }
        return 0;
    }

    private static long PayloadEnd(Stream input, long archiveStart, long macStart)
    {
        if (macStart - archiveStart < RecoveryTrailerSize) return macStart;
        input.Position = macStart - RecoveryTrailerSize;
        byte[] trailer = Read(input, RecoveryTrailerSize);
        if (Encoding.ASCII.GetString(trailer, 80, 8) != "PFTEREC1") return macStart;

        long length = BitConverter.ToInt64(trailer, 16);
        long protectedLength = BitConverter.ToInt64(trailer, 24);
        if (length < 64 + RecoveryTrailerSize || length > macStart - archiveStart - 22 ||
            protectedLength != macStart - length || BitConverter.ToUInt32(trailer, 36) != 1)
            return -1;

        input.Position = protectedLength;
        return Encoding.ASCII.GetString(Read(input, 10)) == "PFTEREC1\u0001\u0001" ? protectedLength : -1;
    }

    private static byte[] Derive(IDigest digest, byte[] input, string salt, string info, int bytes)
    {
        var hkdf = new HkdfBytesGenerator(digest);
        hkdf.Init(new HkdfParameters(input, Encoding.ASCII.GetBytes(salt), Encoding.ASCII.GetBytes(info)));
        var result = new byte[bytes];
        hkdf.GenerateBytes(result, 0, result.Length);
        return result;
    }

    private static byte[] EncodePassword(string password)
    {
        var encoded = new StringBuilder();
        for (int i = 0; i < password.Length; i++)
        {
            int value = Char.ConvertToUtf32(password, i);
            if (value > 0xffff) i++;
            if (value >= 32 && value <= 126) encoded.Append((char)value);
            else encoded.Append(value.ToString(CultureInfo.InvariantCulture));
        }
        return Encoding.ASCII.GetBytes(encoded.ToString());
    }

    private static byte[] Read(Stream input, int count)
    {
        var data = new byte[count];
        Fill(input, data, count);
        return data;
    }

    private static void Fill(Stream input, byte[] buffer, int count)
    {
        int offset = 0;
        while (offset < count)
        {
            int read = input.Read(buffer, offset, count - offset);
            if (read == 0) throw new EndOfStreamException();
            offset += read;
        }
    }
}

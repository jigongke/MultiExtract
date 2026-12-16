using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

internal static class SseDecrypt
{
    private const int HeaderSize = 8;
    private const int SaltSize = 32;
    private const int CheckSize = 32;
    private const int TagSize = 32;
    private const int RecoveryTrailerSize = 88;
    private const int ParallelBlowfishMinimumSize = 32 * 1024 * 1024;
    private const string PasswordVariable = "_MULTIEXTRACT_SSE_PASSPHRASE";
    private static readonly int[] KeySizes = { 32, 32, 32, 32, 32, 32, 56, 128, 64 };
    private static readonly int[] C4 = { 7, 2, 0, 8 };

    public static int Main(string[] args)
    {
        if (args.Length != 2) return 2;
        string password = Environment.GetEnvironmentVariable(PasswordVariable);
        Environment.SetEnvironmentVariable(PasswordVariable, null);
        if (String.IsNullOrEmpty(password)) return 2;

        try
        {
            using (var input = new FileStream(args[0], FileMode.Open, FileAccess.Read, FileShare.Read,
                                              65536, FileOptions.SequentialScan))
            {
                int result = Decrypt(input, args[1], password, true);
                // Desktop SSE also processes a paired low surrogate on its own.
                // The web implementation processes the pair only once.
                if (result == 3 && HasSupplementaryCharacter(password))
                {
                    input.Position = 0;
                    return Decrypt(input, args[1], password, false);
                }
                return result;
            }
        }
        catch (IOException error)
        {
            Console.Error.WriteLine(error.Message);
            return 7;
        }
    }

    private static int Decrypt(Stream input, string outputPath, string password, bool desktopEncoding)
    {
        if (input.Length < HeaderSize + SaltSize + CheckSize + TagSize + 22) return 4;
        byte[] header = Read(input, HeaderSize);
        if (Encoding.ASCII.GetString(header, 0, 5) != "SSEFE" || (header[5] != 3 && header[5] != 4) || header[6] > 9)
            return 4;
        bool legacyMac = header[5] == 3;
        int[] algorithms = header[6] == 9 ? C4 : new[] { (int)header[6] };
        var engines = new IBlockCipher[algorithms.Length];
        int keySize = 0, nonceSize = 0, largestBlock = CheckSize;
        for (int i = 0; i < engines.Length; i++)
        {
            engines[i] = CreateEngine(algorithms[i]);
            int block = engines[i].GetBlockSize();
            keySize += KeySizes[algorithms[i]];
            nonceSize += block;
            largestBlock = Math.Max(largestBlock, block);
        }

        var iterations = 10 << (header[7] & 15);
        var memory = 10240 << (header[7] >> 4);
        if (iterations > 2048 || memory > 262144) return 4;

        Console.WriteLine("KEY");
        byte[] salt = Read(input, SaltSize);
        byte[] passwordBytes = EncodePassword(password, desktopEncoding);
        byte[] initial = Derive(new SkeinDigest(1024, 1024), passwordBytes, "memorySalt", "memoryInfo", 256);
        byte[] stretched = new byte[256];
        var argon = new Argon2BytesGenerator();
        argon.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithSalt(salt).WithIterations(iterations).WithMemoryAsKB(memory).WithParallelism(4).Build());
        argon.GenerateBytes(initial, stretched);
        byte[] cipherKey = Derive(new Sha3Digest(512), stretched, "encKeySalt", "encKeyInfo", keySize);
        byte[] macKey = Derive(new Sha3Digest(512), stretched, "authKeySalt", "authKeyInfo", legacyMac ? 64 : 32);
        byte[] nonce = Derive(new Sha3Digest(512), stretched, "nonceSalt", "nonceInfo", nonceSize);

        Array.Clear(passwordBytes, 0, passwordBytes.Length);
        Array.Clear(initial, 0, initial.Length);
        Array.Clear(stretched, 0, stretched.Length);
        int workers = Math.Min(4, Math.Max(1, Environment.ProcessorCount / 2));
        KeyParameter blowfishKey = (header[6] == 3 || header[6] == 6)
            && input.Length >= ParallelBlowfishMinimumSize
#if !NATIVE_PREVIEW
            && workers > 1
#endif
            ? new KeyParameter(cipherKey) : null;
        var ciphers = new SicBlockCipher[engines.Length];
        int keyOffset = 0, nonceOffset = 0;
        for (int i = 0; i < ciphers.Length; i++)
        {
            int keyPart = KeySizes[algorithms[i]], noncePart = engines[i].GetBlockSize();
            ciphers[i] = new SicBlockCipher(engines[i]);
            ciphers[i].Init(false, new ParametersWithIV(new KeyParameter(cipherKey, keyOffset, keyPart),
                                                       nonce, nonceOffset, noncePart));
            keyOffset += keyPart;
            nonceOffset += noncePart;
        }
        Array.Clear(cipherKey, 0, cipherKey.Length);

        byte[] prefix = Read(input, CheckSize);
        byte[] decodedPrefix = new byte[largestBlock];
        Buffer.BlockCopy(prefix, 0, decodedPrefix, 0, prefix.Length);
        Transform(ciphers, decodedPrefix, CheckSize);
        for (int i = 0; i < CheckSize; i++)
        {
            byte value = decodedPrefix[i];
            if ((value < 'a' || value > 'z') && (value < '0' || value > '9')) return 3;
        }

#if NATIVE_PREVIEW
        var mac = new PayloadMac(macKey, legacyMac);
#else
        IDigest mac;
        if (legacyMac)
            mac = new Blake2bDigest(macKey, TagSize, null, null);
        else
        {
            var blake3 = new Blake3Digest();
            blake3.Init(Blake3Parameters.Key(macKey));
            mac = blake3;
        }
#endif
        Array.Clear(macKey, 0, macKey.Length);
        foreach (byte[] part in new[] { nonce, header, salt, prefix })
            mac.BlockUpdate(part, 0, part.Length);

        long archiveStart = input.Position;
        long macStart = input.Length - TagSize;
        // The optional plain recovery bytes participate in the MAC only.
        long archiveEnd = legacyMac ? macStart : PayloadEnd(input, archiveStart, macStart);
        if (archiveEnd < 0) return 6;
        input.Position = archiveStart;

        // Keep unauthenticated plaintext in the caller's private staging directory.
        // The caller opens the ZIP only after this process confirms the MAC.
        var blowfish = blowfishKey == null ? null : new ParallelBlowfishCtr(blowfishKey, nonce, workers);
        var ciphertext = new byte[blowfish == null ? 65536 : blowfish.BufferSize];
        long total = macStart - archiveStart;
        var timer = Stopwatch.StartNew();
        long reportedAt = 0;
        bool verified = false;
        Stream output = null;
        bool mapped = false;
#if NATIVE_PREVIEW
        if (outputPath.StartsWith("ME-RAM-", StringComparison.Ordinal))
        {
            mapped = true;
            try { output = FastSse.OpenBuffer(outputPath, archiveEnd - archiveStart); }
            catch (IOException) { return 8; }
            catch (UnauthorizedAccessException) { return 8; }
            catch (OutOfMemoryException) { return 8; }
            catch (ArgumentException) { return 8; }
        }
#endif
        if (!mapped)
            output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                    65536, FileOptions.SequentialScan);
        try
        {
            using (output)
            {
                // Rewind the CTR state: the 32-byte password check may end inside a cipher block.
                foreach (var cipher in ciphers) cipher.Reset();
                long ctrStart = archiveStart - CheckSize;
                input.Position = ctrStart;
                int skip = CheckSize;
                while (input.Position < macStart)
                {
                    bool decrypt = input.Position < archiveEnd;
                    long limit = decrypt ? archiveEnd : macStart;
                    long streamOffset = input.Position - ctrStart;
                    int count = (int)Math.Min(ciphertext.Length, limit - input.Position);
                    Fill(input, ciphertext, count);
                    mac.BlockUpdate(ciphertext, skip, count - skip);
                    if (decrypt)
                    {
                        if (blowfish == null)
                        {
                            Transform(ciphers, ciphertext, count);
                            output.Write(ciphertext, skip, count - skip);
                        }
                        else
                            ciphertext = blowfish.Queue(ciphertext, count, skip, streamOffset, output);
                    }
                    skip = 0;
                    long elapsed = timer.ElapsedMilliseconds;
                    if (elapsed - reportedAt >= 250 || input.Position == macStart)
                    {
                        Console.WriteLine("DATA {0} {1} {2}", input.Position - archiveStart, total, elapsed);
                        reportedAt = elapsed;
                    }
                }
                if (blowfish != null) blowfish.Finish(output);
                byte[] computed = new byte[TagSize];
                mac.DoFinal(computed, 0);
                if (!Arrays.FixedTimeEquals(computed, Read(input, TagSize))) return 6;
            }
            verified = true;
            return 0;
        }
        finally
        {
            if (!verified && !mapped) File.Delete(outputPath);
        }
    }

    private static IBlockCipher CreateEngine(int algorithm)
    {
        switch (algorithm)
        {
            case 0: return new AesEngine();
            case 1: return new RC6Engine();
            // The SSE Serpent code uses the Tnepres byte ordering.
            case 2: return new TnepresEngine();
            case 3:
            case 6: return new BlowfishEngine();
            case 4: return new TwofishEngine();
            case 5: return new Gost28147Engine();
            case 7: return new ThreefishEngine(1024);
            case 8: return new Shacal2CtrEngine();
            default: throw new ArgumentOutOfRangeException("algorithm");
        }
    }

    private static void Transform(SicBlockCipher[] ciphers, byte[] data, int count)
    {
        foreach (var cipher in ciphers)
        {
            int blockSize = cipher.GetBlockSize();
            for (int offset = 0; offset < count; offset += blockSize)
                cipher.ProcessBlock(data, offset, data, offset);
        }
    }

    // The existing SIC implementation handles each range. Only the starting counter differs.
    // Ranges line up on cipher blocks and use independent cipher instances and byte slices.
    private sealed class ParallelBlowfishCtr
    {
        private const int BlockSize = 8;
        private const int RangeSize = 512 * 1024;
        private readonly byte[] nonce;
#if NATIVE_PREVIEW
        private readonly byte[] schedule;
#else
        private readonly SicBlockCipher[] ciphers;
#endif
        private readonly ParallelOptions options;
        private byte[] pendingBuffer;
        private Task pending;
        private int pendingSkip, pendingCount;

        public ParallelBlowfishCtr(KeyParameter key, byte[] nonce, int workers)
        {
            this.nonce = nonce;
#if NATIVE_PREVIEW
            if (nonce.Length != BlockSize) throw new ArgumentException();
            byte[] raw = key.GetKey();
            schedule = new byte[FastSse.bf_size()];
            FastSse.bf_init_key(schedule, raw, raw.Length);
            Array.Clear(raw, 0, raw.Length);
#else
            ciphers = new SicBlockCipher[workers];
#endif
            options = new ParallelOptions { MaxDegreeOfParallelism = workers };
            pendingBuffer = new byte[BufferSize];
#if !NATIVE_PREVIEW
            for (int i = 0; i < workers; i++)
            {
                ciphers[i] = new SicBlockCipher(new BlowfishEngine());
                ciphers[i].Init(false, new ParametersWithIV(key, nonce));
            }
#endif
        }

        public int BufferSize { get { return options.MaxDegreeOfParallelism * RangeSize; } }

        // Read and authenticate the next buffer while workers decrypt the current one.
        // The caller thread writes each completed buffer in input order.
        public byte[] Queue(byte[] data, int count, int skip, long streamOffset, Stream output)
        {
            if (pending != null) pending.GetAwaiter().GetResult();
            byte[] ready = pendingBuffer;
            int readySkip = pendingSkip, readyCount = pendingCount;
            pending = Task.Run(() => Transform(data, count, streamOffset));
            pendingBuffer = data;
            pendingSkip = skip;
            pendingCount = count - skip;
            if (readyCount > 0) output.Write(ready, readySkip, readyCount);
            return ready;
        }

        public void Finish(Stream output)
        {
            if (pending == null) return;
            pending.GetAwaiter().GetResult();
#if NATIVE_PREVIEW
            Array.Clear(schedule, 0, schedule.Length);
#endif
            output.Write(pendingBuffer, pendingSkip, pendingCount);
        }

        private void Transform(byte[] data, int count, long streamOffset)
        {
            int ranges = (count + RangeSize - 1) / RangeSize;
            if (ranges == 1)
                TransformRange(data, count, streamOffset, 0);
            else
                Parallel.For(0, ranges, options, lane => TransformRange(data, count, streamOffset, lane));
        }

        private void TransformRange(byte[] data, int count, long streamOffset, int lane)
        {
            int start = lane * RangeSize;
            int end = Math.Min(count, start + RangeSize);
#if NATIVE_PREVIEW
            if (start < 0 || end < start || end > data.Length || streamOffset % BlockSize != 0)
                throw new ArgumentOutOfRangeException();
            FastSse.bf_xor(schedule, nonce, data, start, end - start, streamOffset + start);
#else
            long blocks = (streamOffset + start) / BlockSize;
            var counter = (byte[])nonce.Clone();
            for (int i = counter.Length - 1; i >= 0 && blocks != 0; i--)
            {
                blocks += counter[i];
                counter[i] = (byte)blocks;
                blocks >>= 8;
            }
            var cipher = ciphers[lane];
            cipher.Init(false, new ParametersWithIV(null, counter));
            for (int offset = start; offset < end; offset += BlockSize)
                cipher.ProcessBlock(data, offset, data, offset);
#endif
        }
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

    private static bool HasSupplementaryCharacter(string password)
    {
        for (int i = 0; i < password.Length - 1; i++)
            if (Char.IsSurrogatePair(password, i)) return true;
        return false;
    }

    private static byte[] EncodePassword(string password, bool desktopEncoding)
    {
        var encoded = new StringBuilder();
        for (int i = 0; i < password.Length; i++)
        {
            int value = password[i];
            if (Char.IsSurrogatePair(password, i))
            {
                value = Char.ConvertToUtf32(password, i);
                if (!desktopEncoding) i++;
            }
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

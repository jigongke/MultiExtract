using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

// SHACAL-2 uses the SHA-256 rounds without the hash's final addition.
// SSE uses a 512-bit key and needs only the encryption primitive for CTR.
internal sealed class Shacal2CtrEngine : IBlockCipher
{
    private static readonly uint[] RoundConstants = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };

    private readonly uint[] schedule = new uint[64];

    public string AlgorithmName { get { return "SHACAL-2"; } }

    public int GetBlockSize() { return 32; }

    public void Init(bool forEncryption, ICipherParameters parameters)
    {
        var keyParameter = parameters as KeyParameter;
        if (!forEncryption || keyParameter == null)
            throw new ArgumentException("SHACAL-2 CTR requires an encryption key");
        byte[] key = keyParameter.GetKey();
        if (key.Length != 64) throw new ArgumentException("SHACAL-2 requires a 512-bit SSE key");
        for (int i = 0; i < 16; i++) schedule[i] = ReadWord(key, i * 4);
        Array.Clear(key, 0, key.Length);
        unchecked
        {
            for (int i = 16; i < schedule.Length; i++)
            {
                uint x = schedule[i - 15], y = schedule[i - 2];
                uint sigma0 = Rotate(x, 7) ^ Rotate(x, 18) ^ (x >> 3);
                uint sigma1 = Rotate(y, 17) ^ Rotate(y, 19) ^ (y >> 10);
                schedule[i] = schedule[i - 16] + sigma0 + schedule[i - 7] + sigma1;
            }
        }
    }

    public int ProcessBlock(byte[] input, int inputOffset, byte[] output, int outputOffset)
    {
        uint a = ReadWord(input, inputOffset), b = ReadWord(input, inputOffset + 4);
        uint c = ReadWord(input, inputOffset + 8), d = ReadWord(input, inputOffset + 12);
        uint e = ReadWord(input, inputOffset + 16), f = ReadWord(input, inputOffset + 20);
        uint g = ReadWord(input, inputOffset + 24), h = ReadWord(input, inputOffset + 28);
        unchecked
        {
            for (int i = 0; i < schedule.Length; i++)
            {
                uint sum1 = Rotate(e, 6) ^ Rotate(e, 11) ^ Rotate(e, 25);
                uint choose = (e & f) ^ (~e & g);
                uint t1 = h + sum1 + choose + RoundConstants[i] + schedule[i];
                uint sum0 = Rotate(a, 2) ^ Rotate(a, 13) ^ Rotate(a, 22);
                uint majority = (a & b) ^ (a & c) ^ (b & c);
                h = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + sum0 + majority;
            }
        }
        WriteWord(a, output, outputOffset);
        WriteWord(b, output, outputOffset + 4);
        WriteWord(c, output, outputOffset + 8);
        WriteWord(d, output, outputOffset + 12);
        WriteWord(e, output, outputOffset + 16);
        WriteWord(f, output, outputOffset + 20);
        WriteWord(g, output, outputOffset + 24);
        WriteWord(h, output, outputOffset + 28);
        return GetBlockSize();
    }

    private static uint Rotate(uint value, int bits) { return (value >> bits) | (value << (32 - bits)); }

    private static uint ReadWord(byte[] data, int i)
    {
        return ((uint)data[i] << 24) | ((uint)data[i + 1] << 16) | ((uint)data[i + 2] << 8) | data[i + 3];
    }

    private static void WriteWord(uint value, byte[] data, int i)
    {
        data[i] = (byte)(value >> 24);
        data[i + 1] = (byte)(value >> 16);
        data[i + 2] = (byte)(value >> 8);
        data[i + 3] = (byte)value;
    }
}

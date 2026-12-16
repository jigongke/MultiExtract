using System;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using Org.BouncyCastle.Crypto.Digests;

[assembly:DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]

internal static class FastSse
{
    internal static MemoryMappedViewStream OpenBuffer(string name, long length)
    {
        using (var mapping = MemoryMappedFile.OpenExisting(name, MemoryMappedFileRights.Write))
        {
            using (var header = mapping.CreateViewAccessor(0, 8, MemoryMappedFileAccess.Write))
                header.Write(0, length);
            return mapping.CreateViewStream(8, length, MemoryMappedFileAccess.Write);
        }
    }

    private const string Library = "MultiExtractSse.dll";
    [DllImport(Library)] internal static extern int bf_size();
    [DllImport(Library)] internal static extern void bf_init_key([Out] byte[] schedule, byte[] key, int length);
    [DllImport(Library)] internal static extern void bf_xor(byte[] schedule, byte[] iv, [In,Out] byte[] data,
                                                           int start, int length, long offset);
    [DllImport(Library)] internal static extern int mac_size();
    [DllImport(Library)] internal static extern void mac_start([Out] byte[] state, byte[] key);
    [DllImport(Library)] internal static extern void mac_feed([In,Out] byte[] state, byte[] input, int offset, int size);
    [DllImport(Library)] internal static extern void mac_finish(byte[] state, [Out] byte[] tag);
}

internal sealed class PayloadMac
{
    readonly Blake2bDigest v3;
    readonly byte[] state;

    public PayloadMac(byte[] key, bool legacy)
    {
        if (legacy) v3 = new Blake2bDigest(key, 32, null, null);
        else
        {
            if (key.Length != 32) throw new ArgumentException();
            state = new byte[FastSse.mac_size()];
            FastSse.mac_start(state, key);
        }
    }
    public void BlockUpdate(byte[] input, int offset, int size)
    {
        if (offset < 0 || size < 0 || offset > input.Length - size) throw new ArgumentOutOfRangeException();
        if (v3 != null) v3.BlockUpdate(input, offset, size);
        else FastSse.mac_feed(state, input, offset, size);
    }
    public void DoFinal(byte[] tag, int offset)
    {
        if (offset != 0 || tag.Length != 32) throw new ArgumentException();
        if (v3 != null) v3.DoFinal(tag, offset);
        else
        {
            FastSse.mac_finish(state, tag);
            Array.Clear(state, 0, state.Length);
        }
    }
}

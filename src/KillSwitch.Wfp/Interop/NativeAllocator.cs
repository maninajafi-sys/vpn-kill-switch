using System.Runtime.InteropServices;

namespace KillSwitch.Wfp.Interop;

/// <summary>Scoped owner of unmanaged allocations made while building a WFP call.</summary>
internal sealed class NativeAllocator : IDisposable
{
    private readonly List<IntPtr> _hglobal = new();
    private readonly List<IntPtr> _fwpm = new();

    public IntPtr Alloc(int size)
    {
        var p = Marshal.AllocHGlobal(size);
        _hglobal.Add(p);
        unsafe { new Span<byte>((void*)p, size).Clear(); }
        return p;
    }

    public IntPtr String(string? s)
    {
        if (s is null) return IntPtr.Zero;
        var p = Marshal.StringToHGlobalUni(s);
        _hglobal.Add(p);
        return p;
    }

    public IntPtr Struct<T>(T value) where T : struct
    {
        var p = Alloc(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(value, p, false);
        return p;
    }

    public IntPtr Bytes(byte[] bytes)
    {
        var p = Alloc(bytes.Length);
        Marshal.Copy(bytes, 0, p, bytes.Length);
        return p;
    }

    /// <summary>Tracks memory returned by fwpuclnt that must be freed with FwpmFreeMemory0.</summary>
    public void TrackFwpm(IntPtr p)
    {
        if (p != IntPtr.Zero) _fwpm.Add(p);
    }

    public void Dispose()
    {
        foreach (var p in _hglobal) Marshal.FreeHGlobal(p);
        for (var i = 0; i < _fwpm.Count; i++)
        {
            var p = _fwpm[i];
            NativeMethods.FwpmFreeMemory0(ref p);
        }
        _hglobal.Clear();
        _fwpm.Clear();
    }
}

using System.Runtime.InteropServices;
using KillSwitch.Wfp.Interop;

namespace KillSwitch.Wfp.Tests;

/// <summary>Guards against memory corruption: sizes must match the x64 Windows SDK.</summary>
public class InteropLayoutTests
{
    [Fact]
    public void Process_is_64_bit() => Assert.Equal(8, IntPtr.Size);

    [Theory]
    [InlineData(typeof(FWP_VALUE0), 16)]
    [InlineData(typeof(FWP_BYTE_BLOB), 16)]
    [InlineData(typeof(FWPM_DISPLAY_DATA0), 16)]
    [InlineData(typeof(FWPM_FILTER_CONDITION0), 40)]
    [InlineData(typeof(FWPM_SESSION0), 72)]
    [InlineData(typeof(FWPM_PROVIDER0), 64)]
    [InlineData(typeof(FWPM_SUBLAYER0), 72)]
    [InlineData(typeof(FWPM_FILTER0), 200)]
    public void Struct_size_matches_sdk(Type type, int expected) => Assert.Equal(expected, Marshal.SizeOf(type));

    [Theory]
    [InlineData(nameof(FWPM_FILTER0.layerKey), 64)]
    [InlineData(nameof(FWPM_FILTER0.weight), 96)]
    [InlineData(nameof(FWPM_FILTER0.filterCondition), 120)]
    [InlineData(nameof(FWPM_FILTER0.action), 128)]
    [InlineData(nameof(FWPM_FILTER0.providerContextLow), 152)]
    [InlineData(nameof(FWPM_FILTER0.filterId), 176)]
    public void Filter_field_offsets_match_sdk(string field, int expected) =>
        Assert.Equal(expected, (int)Marshal.OffsetOf<FWPM_FILTER0>(field));
}

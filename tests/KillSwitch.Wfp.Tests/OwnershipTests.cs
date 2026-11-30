using KillSwitch.Wfp.Engine;

namespace KillSwitch.Wfp.Tests;

// T10
public class OwnershipTests
{
    private static readonly WfpIdentity Id = WfpIdentity.Product;
    private static readonly Guid Other = new("4b153735-1049-4480-aab4-d1b9bdc03710");

    public static TheoryData<Guid?, Guid, bool> Cases => new()
    {
        { Id.ProviderKey, Id.SubLayerKey, true },
        { Id.ProviderKey, Other, true },
        { Other, Id.SubLayerKey, true },
        { null, Id.SubLayerKey, true },
        { null, Other, false },
        { Other, Other, false },
        { null, Guid.Empty, false },
        { Guid.Empty, Guid.Empty, false },
        { Id.SubLayerKey, Id.ProviderKey, false }, // swapped keys must not match
    };

    [Theory]
    [MemberData(nameof(Cases))]
    public void IsOwned_matches_only_our_provider_or_sublayer(Guid? provider, Guid subLayer, bool expected) =>
        Assert.Equal(expected, Id.IsOwned(provider, subLayer));
}

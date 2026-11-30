using KillSwitch.Network.Interop;
using Microsoft.Extensions.Logging;

namespace KillSwitch.Network;

public enum NetworkChangeKind { Interface, Route, Address }

public interface INetworkChangeMonitor : IDisposable
{
    /// <summary>Raised on a thread-pool thread. Handlers must only enqueue work (the state machine serializes it).</summary>
    event Action<NetworkChangeKind>? Changed;
    void Start();
}

/// <summary>
/// Event-driven (not polling) notifications for interface, route and unicast address changes,
/// covering TUN removal, default gateway changes and Wi-Fi/Ethernet transitions.
/// </summary>
public sealed class NetworkChangeMonitor(ILogger<NetworkChangeMonitor> logger) : INetworkChangeMonitor
{
    // Delegates must stay referenced for as long as the native registrations exist.
    private IpHelper.MibChangeCallback? _onInterface, _onRoute, _onAddress;
    private readonly List<IntPtr> _handles = new();
    private readonly object _gate = new();

    public event Action<NetworkChangeKind>? Changed;

    public void Start()
    {
        lock (_gate)
        {
            if (_handles.Count > 0) return;
            _onInterface = (_, _, _) => Raise(NetworkChangeKind.Interface);
            _onRoute = (_, _, _) => Raise(NetworkChangeKind.Route);
            _onAddress = (_, _, _) => Raise(NetworkChangeKind.Address);

            Register("NotifyIpInterfaceChange", (ref IntPtr h) => IpHelper.NotifyIpInterfaceChange(IpHelper.AF_UNSPEC, _onInterface, IntPtr.Zero, false, ref h));
            Register("NotifyRouteChange2", (ref IntPtr h) => IpHelper.NotifyRouteChange2(IpHelper.AF_UNSPEC, _onRoute, IntPtr.Zero, false, ref h));
            Register("NotifyUnicastIpAddressChange", (ref IntPtr h) => IpHelper.NotifyUnicastIpAddressChange(IpHelper.AF_UNSPEC, _onAddress, IntPtr.Zero, false, ref h));
        }
    }

    private delegate uint Registrar(ref IntPtr handle);

    private void Register(string name, Registrar reg)
    {
        var h = IntPtr.Zero;
        var rc = reg(ref h);
        if (rc != IpHelper.NO_ERROR)
            throw new InvalidOperationException($"{name} failed with {rc}.");
        _handles.Add(h);
    }

    private void Raise(NetworkChangeKind kind)
    {
        try { Changed?.Invoke(kind); }
        catch (Exception ex) { logger.LogError(ex, "Network change handler threw."); }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var h in _handles) IpHelper.CancelMibChangeNotify2(h);
            _handles.Clear();
        }
    }
}

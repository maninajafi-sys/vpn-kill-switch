using System.Net;
using KillSwitch.Core;
using KillSwitch.Core.Intent;
using KillSwitch.Engine;
using KillSwitch.Engine.Dns;
using KillSwitch.Network;
using KillSwitch.Service;
using KillSwitch.Wfp;
using KillSwitch.Wfp.Engine;
using KillSwitch.Wfp.Model;
using KillSwitch.Wfp.Policy;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = KillSwitchIds.ServiceName);
builder.Logging.AddEventLog(o => o.SourceName = KillSwitchIds.ProductName);

// Settings are read at startup. A corrupt settings file stops the service from starting;
// existing persistent blocks keep enforcing in the meantime (fail-closed).
var dataDir = KillSwitchIds.DataDirectory;
SecureDirectory.Ensure(dataDir);
var settingsStore = new SettingsStore();
var settings = settingsStore.Load();
var settingsHolder = new SettingsHolder(settingsStore, settings);

var serviceExe = ExecutableVerifier.Verify(Environment.ProcessPath
    ?? throw new InvalidOperationException("Cannot determine service executable path."));
var doh = new DohClient(settings.DohUrl);

builder.Services.AddSingleton(settingsHolder);
builder.Services.AddSingleton<Func<ServiceSettings>>(() => settingsHolder.Current);
builder.Services.AddSingleton(new PolicyOptions
{
    AllowPrivateEndpoints = settings.AllowPrivateEndpoints,
    ProtectedAppsProvider = () => settingsHolder.Current.ProtectedApps.Where(File.Exists).ToList(),
    EnableBootTimeFilters = settings.EnableBootTimeFilters,
});
builder.Services.AddSingleton<PolicyPlanner>();
builder.Services.AddSingleton<IWfpEngineFactory, WfpNativeEngineFactory>(_ => new WfpNativeEngineFactory());
builder.Services.AddSingleton<IKillSwitchFirewall, KillSwitchFirewall>();
builder.Services.AddSingleton<IIntentStore>(_ => new IntentStore());
builder.Services.AddSingleton(sp => new SecurityLog(sp.GetRequiredService<ILogger<SecurityLog>>(), Path.Combine(dataDir, "logs")));

builder.Services.AddSingleton<INetworkInventory, NetworkInventory>();
builder.Services.AddSingleton<IRoutingInspector, RoutingInspector>();
builder.Services.AddSingleton<ITcpConnectionTable, TcpConnectionTable>();
builder.Services.AddSingleton<INetworkChangeMonitor, NetworkChangeMonitor>();
builder.Services.AddSingleton<ISystemObserver, SystemObserver>();

builder.Services.AddSingleton<IDohClient>(doh);
builder.Services.AddSingleton<IEndpointResolver>(_ => new EndpointResolver(doh, Path.Combine(dataDir, "dns-cache.json")));
builder.Services.AddSingleton(new ProbeOptions
{
    Targets = settings.ProbeUrls?.Select(u => new Uri(u)).ToList() ?? new ProbeOptions().Targets,
    RequiredSuccesses = settings.ProbeRequiredSuccesses,
});
// The probe resolves names with DoH sent FROM the TUN address: while the tunnel is unverified, only this
// process may use TUN, so the Windows DNS client (svchost) cannot be used.
builder.Services.AddSingleton<ITunnelProber>(sp => new TunnelProber(
    sp.GetRequiredService<ProbeOptions>(), sp.GetRequiredService<ILogger<TunnelProber>>(),
    async (host, bind, ct) => (await doh.ResolveAsync(host, bind, ct)).Select(a => a.Address).ToArray()));

builder.Services.AddSingleton(sp => new ProtectionEngine(
    sp.GetRequiredService<IKillSwitchFirewall>(),
    sp.GetRequiredService<ISystemObserver>(),
    sp.GetRequiredService<IEndpointResolver>(),
    sp.GetRequiredService<ITunnelProber>(),
    sp.GetRequiredService<IIntentStore>(),
    sp.GetRequiredService<Func<ServiceSettings>>(),
    sp.GetRequiredService<PolicyPlanner>(),
    serviceExe,
    new BootstrapResolver(doh.ResolverAddress, doh.Port),
    sp.GetRequiredService<SecurityLog>()));

builder.Services.AddSingleton(new KillSwitch.Engine.PublicIp.PublicIpMonitor(settings.IpChangeWarningThreshold));
builder.Services.AddSingleton<KillSwitch.Engine.PublicIp.IPublicIpSource>(_ => new KillSwitch.Engine.PublicIp.HttpPublicIpSource());
builder.Services.AddSingleton(sp => new KillSwitch.Engine.Privacy.GhostMode(
    new KillSwitch.Engine.Privacy.WindowsRegistryAccess(), new KillSwitch.Engine.Privacy.WindowsTimeZoneAccess(),
    Path.Combine(dataDir, "ghost.json"), sp.GetRequiredService<SecurityLog>()));
builder.Services.AddSingleton<StatusMapper>();
builder.Services.AddSingleton<IpMonitorHost>();

builder.Services.AddHostedService<EngineHost>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<IpMonitorHost>());
builder.Services.AddHostedService<PipeServer>();

builder.Build().Run();

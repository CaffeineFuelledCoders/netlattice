using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace Netlattice
{
    /// <summary>
    /// Container entry point. Wires the agent ingest listener, the website rater, syslog forwarding and the
    /// web UI together, then runs a single apply/rate/scan loop until the container is told to stop.
    /// Everything is driven by environment variables (see Config); there is no WinForms window.
    /// </summary>
    internal static class Program
    {
        private static readonly ManualResetEventSlim _quit = new ManualResetEventSlim(false);

        private static int Main()
        {
            var cfg = Config.Load();
            Log("Netlattice Collector " + Brand.Version + " (Docker) starting");
            Log("data directory " + cfg.DataDir + ", ingest port " + cfg.IngestPort + ", web port " + cfg.WebPort);
            Log(cfg.Saved
                ? "loaded saved settings from " + cfg.DataDir + "/webconfig.ini"
                : "no saved web settings found in " + cfg.DataDir + " — using environment variables. (If you configured settings in the web UI and they vanished, " + cfg.DataDir + " is not mapped to a persistent host path.)");

            var fleet = new Fleet();
            var resolver = new Resolver();

            var rater = new SiteRater();
            rater.UseUt1 = cfg.UseUt1; rater.UseRadar = cfg.UseRadar; rater.UseVt = cfg.UseVt;
            rater.UseIntel = cfg.UseIntel; rater.UseFamily = cfg.UseFamily; rater.UseHints = cfg.UseHints;
            rater.Configure(cfg.CfToken, cfg.CfAccount, cfg.VtKey);
            Log("rating sources: " + SourcesLine(cfg));

            var syslog = new SyslogReporter();
            if (cfg.SyslogEnabled)
            {
                syslog.Apply(cfg.ToSyslog());
                Log("syslog -> " + cfg.SyslogProtocol + "://" + cfg.SyslogHost + ":" + cfg.SyslogPort + " (" + syslog.Status + ")");
            }

            Store store = null;
            if (cfg.DbEnabled)
            {
                try
                {
                    store = new Store(cfg.DbPath);
                    Log("database ENABLED -> " + store.Path + " (retention days: websites=" + Ret(cfg.RetainWebsitesDays)
                        + ", ports/connections=" + Ret(cfg.RetainPortsDays) + ", devices=" + Ret(cfg.RetainDevicesDays) + ")");
                }
                catch (Exception ex)
                {
                    Log("WARNING: could not open database at " + cfg.DbPath + " (" + ex.Message + ") — falling back to in-memory only");
                    store = null;
                }
            }
            else Log("database not configured — running in-memory (set NETLATTICE_DB_PATH to enable persistence)");

            // When both the database and syslog/Pushover are on, make "once per day" site alerts durable so a
            // container restart doesn't re-raise everything it already sent today.
            if (store != null) syslog.DurableGate = store.AlertOnce;

            // Shared, swappable handle so the web Settings page can open/close the database live (no restart).
            var holder = new StoreHolder { Store = store };

            // Light active discovery of non-Netlattice LAN hosts for the map's hover tooltips. The prober
            // always exists so it can be switched on/off live from Settings; it idles when disabled.
            var probe = new HostProbe(resolver) { Enabled = cfg.ProbeHosts };
            probe.Start();
            Log(cfg.ProbeHosts
                ? "LAN host probing ENABLED (reverse DNS + gentle port scan for map tooltips; turn off in Settings or PROBE_LAN_HOSTS=0)"
                : "LAN host probing disabled (enable in Settings or PROBE_LAN_HOSTS=1)");

            // Built-in agent for the host the collector runs on (reads the host's /proc, read-only).
            var self = new LocalProbe(cfg.HostProc, cfg.SelfIntervalSeconds, cfg.MonitorSelf, cfg.SelfName, cfg.HostSys);
            Log(cfg.MonitorSelf
                ? "monitor-self ENABLED (" + (self.HostProcPresent
                    ? "reading host /proc at " + cfg.HostProc
                    : "host /proc NOT mounted at " + cfg.HostProc + " — add a read-only Path mapping /proc, see the template") + ")"
                : "monitor-self disabled (enable in Settings or MONITOR_SELF=1, and mount the host /proc read-only)");

            // CISA KEV feed: flag installed software with actively-exploited vulnerabilities. Refreshed daily
            // on its own thread (it does a network fetch, so it never runs inside the fleet lock).
            var cve = new CveFeed(cfg.CveWarn) { NvdApiKey = cfg.NvdApiKey };
            Log(cfg.CveWarn ? "CVE warnings ENABLED (CISA KEV + NVD version matching)" : "CVE warnings disabled (enable in Settings)");
            new Thread(() =>
            {
                DateTime last = DateTime.MinValue;
                while (!_quit.IsSet)
                {
                    try
                    {
                        if (cve.Enabled && (DateTime.Now - last).TotalHours >= 24)
                        {
                            cve.Refresh();   // KEV
                            // Pre-fetch NVD version data for the CVEs that actually match installed software.
                            var store = holder.Store;
                            if (store != null)
                            {
                                var ids = new HashSet<string>();
                                foreach (var inv in store.AllInventoryForCmdb())
                                {
                                    List<WireSoftware> sw;
                                    try { sw = Json.Deserialize<List<WireSoftware>>(inv[26]); } catch { continue; }
                                    if (sw == null) continue;
                                    foreach (var s in sw) foreach (var k in cve.KevMatch(s.N, s.P)) if (k.Cve != null) ids.Add(k.Cve);
                                }
                                cve.PrefetchNvd(ids);
                            }
                            last = DateTime.Now;
                        }
                    }
                    catch (Exception ex) { Log("KEV/NVD refresh error: " + ex.Message); }
                    _quit.Wait(TimeSpan.FromMinutes(5));
                }
            }) { IsBackground = true, Name = "Netlattice KEV/NVD" }.Start();

            var server = new CollectorServer { Key = cfg.Key, AutoInventory = true };
            try { server.Start(cfg.IngestPort); }
            catch (Exception ex) { Log("FATAL: cannot listen on ingest port " + cfg.IngestPort + ": " + ex.Message); return 1; }
            Log("listening for agents on tcp/" + cfg.IngestPort + (cfg.Key.Length > 0 ? " (shared key required)" : ""));

            var web = new WebServer(fleet, rater, resolver, cfg, syslog, holder, probe, self, cve, server);
            try { web.Start(); }
            catch (Exception ex) { Log("FATAL: cannot serve web UI on port " + cfg.WebPort + ": " + ex.Message); return 1; }
            Log("web UI on http://0.0.0.0:" + cfg.WebPort + "/");

            // Stop cleanly on docker stop (SIGTERM) and Ctrl-C (SIGINT).
            Console.CancelKeyPress += (s, e) => { e.Cancel = true; _quit.Set(); };
            AppDomain.CurrentDomain.ProcessExit += (s, e) => _quit.Set();
            System.Runtime.Loader.AssemblyLoadContext.Default.Unloading += _ => _quit.Set();

            var loop = new Thread(() => Loop(fleet, resolver, rater, syslog, server, cfg, holder, probe, self)) { IsBackground = true, Name = "Netlattice main" };
            loop.Start();

            _quit.Wait();
            Log("shutting down");
            try { web.Stop(); } catch { }
            try { server.Dispose(); } catch { }
            try { syslog.Dispose(); } catch { }
            try { rater.Dispose(); } catch { }
            if (probe != null) { try { probe.Dispose(); } catch { } }
            var s = holder.Store;
            if (s != null) { try { s.Flush(fleet, rater, fleet.IpOwners(), FleetDns(resolver), FleetPtr(resolver)); } catch { } try { s.Dispose(); } catch { } }
            return 0;
        }

        private static Func<Conn, string> FleetDns(Resolver resolver) =>
            c => !string.IsNullOrEmpty(c.DnsName) ? c.DnsName : (c.HasRemote ? resolver.DnsName(c.RemoteIp) : "");
        private static Func<Conn, string> FleetPtr(Resolver resolver) =>
            c => !string.IsNullOrEmpty(c.PtrName) ? c.PtrName : (c.HasRemote ? resolver.ReverseName(c.RemoteIp) : "");
        private static string Ret(int days) => days <= 0 ? "keep forever" : days.ToString();

        private static void Loop(Fleet fleet, Resolver resolver, SiteRater rater, SyslogReporter syslog, CollectorServer server, Config cfg, StoreHolder holder, HostProbe probe, LocalProbe self)
        {
            Func<Conn, string> dns = FleetDns(resolver);
            Func<Conn, string> ptr = FleetPtr(resolver);

            int tick = 0, lastAccepted = -1;
            var lastSyslog = DateTime.MinValue;
            var lastFlush = DateTime.MinValue;
            var lastPrune = DateTime.MinValue;
            var lastSelf = DateTime.MinValue;
            bool selfLogged = false;
            while (!_quit.IsSet)
            {
                try
                {
                    lock (fleet.Sync)
                    {
                    // 1. Drain whatever agents have reported since the last tick.
                    Tuple<Report, string> item;
                    int guard = 0, applied = 0;
                    while (guard++ < 2000 && server.Incoming.TryDequeue(out item))
                    {
                        try { fleet.Apply(item.Item1, item.Item2, false); applied++; } catch { }
                    }

                    // 1b. Snapshot the host itself (built-in agent), on its own cadence.
                    if (self != null && self.Enabled && (DateTime.Now - lastSelf).TotalSeconds >= self.IntervalSeconds)
                    {
                        lastSelf = DateTime.Now;
                        try
                        {
                            var rep = self.Build();
                            if (rep != null)
                            {
                                var hd = fleet.Apply(rep, self.MainIp, false);
                                hd.IsSelf = true;
                                if (!selfLogged) { Log("monitor-self: " + self.Status); selfLogged = true; }
                            }
                        }
                        catch (Exception ex) { Log("monitor-self error: " + ex.Message); }
                    }

                    // 2. Age out devices we haven't heard from, and drop any offline for over 2 minutes.
                    fleet.ExpireOffline();
                    fleet.DropStale(120);

                    // 3. Rate every site in view. SiteGroups.Build drives the rating pipeline; the rater
                    //    persists its own cache on a background thread, so we just keep calling it.
                    var owners = fleet.IpOwners();
                    var sites = SiteGroups.Build(fleet, rater, owners, dns, ptr, true);

                    // Keep the host prober pointed at the current set of non-Netlattice LAN hosts.
                    if (probe != null)
                    {
                        try
                        {
                            probe.Register(fleet.AllConns()
                                .Where(c => c.HasRemote && !c.IsListening && !c.IsUdp
                                            && Resolver.Scope(c.RemoteIp) != "Internet"
                                            && !owners.ContainsKey(c.RemoteIp.ToString()))
                                .Select(c => c.RemoteIp.ToString()).Distinct());
                        }
                        catch { }
                    }

                    // 4. Forward to syslog on its own cadence (every ~15s) when enabled.
                    if (syslog.Running && (DateTime.Now - lastSyslog).TotalSeconds >= 15)
                    {
                        lastSyslog = DateTime.Now;
                        try { syslog.Scan(sites, fleet.Devices.Values, owners); } catch (Exception ex) { Log("syslog scan error: " + ex.Message); }
                    }

                    // 4b. Persist aggregates to the database when enabled: fold the live snapshot into the
                    //     bounded counter rows every ~60s, and prune aged-out rows once a day.
                    var store = holder.Store;   // may have been opened/closed live via the Settings page
                    if (store != null)
                    {
                        if ((DateTime.Now - lastFlush).TotalSeconds >= 60)
                        {
                            lastFlush = DateTime.Now;
                            try { store.Flush(fleet, rater, owners, dns, ptr); }
                            catch (Exception ex) { Log("db flush error: " + ex.Message); }
                        }
                        if (lastPrune.Date != DateTime.Now.Date)
                        {
                            lastPrune = DateTime.Now;
                            try
                            {
                                int removed = store.Prune(cfg.RetainWebsitesDays, cfg.RetainPortsDays, cfg.RetainDevicesDays);
                                if (removed > 0) Log("db prune removed " + removed + " aged row(s)");
                            }
                            catch (Exception ex) { Log("db prune error: " + ex.Message); }
                        }
                    }

                    // 5. Occasional heartbeat in the container log when something changed.
                    if (server.Accepted != lastAccepted && (tick % 15 == 0 || applied > 0))
                    {
                        lastAccepted = server.Accepted;
                        Log("devices=" + fleet.Devices.Count + " online=" + fleet.Devices.Values.Count(d => d.Online)
                            + " reports=" + server.Accepted + (server.Rejected > 0 ? " rejected=" + server.Rejected : "")
                            + " rated=" + rater.Rated + (server.LastRejectReason.Length > 0 ? " lastReject=" + server.LastRejectReason : ""));
                    }
                    }
                }
                catch (Exception ex) { Log("loop error: " + ex.Message); }
                tick++;
                _quit.Wait(2000);
            }
        }

        private static string SourcesLine(Config c)
        {
            var on = new List<string>();
            if (c.UseUt1) on.Add("UT1");
            if (c.UseRadar) on.Add("Cloudflare Radar" + (c.CfToken.Length > 0 ? "" : " (no token)"));
            if (c.UseVt) on.Add("VirusTotal" + (c.VtKey.Length > 0 ? "" : " (no key)"));
            if (c.UseIntel) on.Add("Cloudflare Intel" + (c.CfToken.Length > 0 && c.CfAccount.Length > 0 ? "" : " (not set up)"));
            if (c.UseFamily) on.Add("CF family filter");
            if (c.UseHints) on.Add("name hints");
            return on.Count > 0 ? string.Join(", ", on) : "none";
        }

        internal static void Log(string msg)
        {
            Console.WriteLine(DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + "Z  " + msg);
            Console.Out.Flush();
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;

namespace Netlattice
{
    /// <summary>
    /// The container's web UI, served with the framework's HttpListener (no external web dependencies).
    /// Pages auto-refresh. Reuses the engine's HTML report and CMDB export. Read-only — it never changes
    /// configuration (that is done with environment variables).
    /// </summary>
    internal sealed partial class WebServer
    {
        private readonly HttpListener _listener = new HttpListener();
        private readonly Fleet _fleet;
        private readonly SiteRater _rater;
        private readonly Resolver _resolver;
        private readonly Config _cfg;
        private readonly SyslogReporter _syslog;
        private readonly StoreHolder _holder;      // shared, swappable DB handle (open/close live)
        private Store _store => _holder != null ? _holder.Store : null;   // null unless DB persistence is enabled
        private readonly HostProbe _probe;         // null unless LAN host probing is enabled
        private readonly LocalProbe _self;         // built-in agent for the host the collector runs on
        private readonly CveFeed _cve;             // CISA KEV: actively-exploited-vulnerability warnings
        private readonly CollectorServer _server;  // ingest server; lets /forget reset the inventory handshake
        private readonly Acks _acks;
        private readonly DateTime _started = DateTime.Now;
        private Thread _thread;
        private volatile bool _stop;

        public WebServer(Fleet fleet, SiteRater rater, Resolver resolver, Config cfg, SyslogReporter syslog, StoreHolder holder = null, HostProbe probe = null, LocalProbe self = null, CveFeed cve = null, CollectorServer server = null)
        {
            _fleet = fleet; _rater = rater; _resolver = resolver; _cfg = cfg; _syslog = syslog; _holder = holder; _probe = probe; _self = self; _cve = cve; _server = server;
            _acks = new Acks(cfg.DataDir);
            _listener.Prefixes.Add("http://*:" + cfg.WebPort + "/");
        }

        public void Start()
        {
            _listener.Start();
            _thread = new Thread(Loop) { IsBackground = true, Name = "Netlattice web" };
            _thread.Start();
        }

        private void Loop()
        {
            while (!_stop)
            {
                HttpListenerContext ctx;
                try { ctx = _listener.GetContext(); }
                catch { if (_stop) break; continue; }
                ThreadPool.QueueUserWorkItem(_ => { try { Handle(ctx); } catch (Exception ex) { Console.WriteLine(DateTime.UtcNow.ToString("HH:mm:ss") + "Z  web error " + ctx.Request.Url.AbsolutePath + ": " + ex); SafeFail(ctx); } });
            }
        }

        // Renders that read the live fleet run under the fleet lock so the background loop can't mutate a
        // collection mid-enumeration; the string is built under the lock and sent outside it.
        private string Locked(Func<string> render) { lock (_fleet.Sync) { return render(); } }

        // Last-resort response when a handler throws before anything was sent: a short auto-refreshing page,
        // so the browser recovers on its own instead of sitting on a permanent blank (the old Abort() did).
        private static void SafeFail(HttpListenerContext ctx)
        {
            try
            {
                var b = System.Text.Encoding.UTF8.GetBytes("<!doctype html><html><head><meta http-equiv='refresh' content='3'></head><body style='font-family:Segoe UI,Arial,sans-serif;color:#555;padding:24px'>One moment — refreshing…</body></html>");
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "text/html; charset=utf-8";
                ctx.Response.ContentLength64 = b.Length;
                ctx.Response.OutputStream.Write(b, 0, b.Length);
                ctx.Response.OutputStream.Close();
            }
            catch { try { ctx.Response.Abort(); } catch { } }
        }

        private void Handle(HttpListenerContext ctx)
        {
            string path = ctx.Request.Url.AbsolutePath.TrimEnd('/');
            if (path.Length == 0) path = "/";
            switch (path)
            {
                case "/": Html(ctx, Locked(Dashboard)); break;
                case "/devices": Html(ctx, Locked(() => _store != null ? DevicesPageDb(ctx) : DevicesPage())); break;
                case "/sites": Html(ctx, Locked(() => _store != null ? SitesPageDb(ctx) : SitesPage())); break;
                case "/ports": Html(ctx, Locked(() => _store != null ? PortsPageDb(ctx) : PortsPage())); break;
                case "/connections": Html(ctx, Locked(() => _store != null ? ConnectionsPageDb(ctx) : ConnectionsPage())); break;
                case "/inventory": Html(ctx, Locked(() => _store != null ? InventoryPageDb(ctx) : InventoryPage())); break;
                case "/settings": SettingsRoute(ctx); break;
                case "/recheck": _rater.ClearCache(); Redirect(ctx, "/settings?rechecked=1"); break;
                case "/alert-test": _syslog.SendTest(); Redirect(ctx, "/settings?tested=1"); break;
                case "/ack": _acks.Add(ctx.Request.QueryString["key"]); Redirect(ctx, AckReturn(ctx)); break;
                case "/unack": _acks.Remove(ctx.Request.QueryString["key"]); Redirect(ctx, AckReturn(ctx)); break;
                case "/forget":
                    if (_store == null) { ctx.Response.StatusCode = 404; Send(ctx, "Not in database mode.", "text/plain"); break; }
                    if (ctx.Request.QueryString["confirm"] == "1")
                    { ForgetDevice(ctx.Request.QueryString["dev"] ?? ""); Redirect(ctx, "/devices?forgot=1"); }
                    else Html(ctx, Locked(() => ForgetDevicePage(ctx)));
                    break;
                case "/map": if (_store != null) { ctx.Response.StatusCode = 404; Send(ctx, "Map is disabled in database mode; use the Dashboard.", "text/plain"); } else Html(ctx, Locked(MapPage)); break;
                case "/map.svg": Send(ctx, Locked(() => SvgMap.Render(_fleet, _resolver, MapFilterFrom(ctx.Request.QueryString), _probe, _cfg.MapIdleSeconds)), "image/svg+xml"); break;
                case "/service": Html(ctx, Locked(() => ServicePage(ctx))); break;
                case "/mapfilter.js": Send(ctx, MapFilterJs, "application/javascript"); break;
                case "/report": Send(ctx, Locked(() => ReportWriter.Build(_fleet, _resolver, _rater, DnsOf, PtrOf, Environment.MachineName, _cfg.IngestPort)), "text/html; charset=utf-8"); break;
                case "/cmdb": Cmdb(ctx); break;
                case "/api/state.json": Send(ctx, Locked(StateJson), "application/json"); break;
                case "/health": Send(ctx, "OK", "text/plain"); break;
                case "/icon.png": case "/favicon.ico": SendBytes(ctx, Icon.Png, "image/png"); break;
                case "/style.css": Send(ctx, Css, "text/css"); break;
                default: ctx.Response.StatusCode = 404; Send(ctx, "Not found", "text/plain"); break;
            }
        }

        private static MapFilter MapFilterFrom(System.Collections.Specialized.NameValueCollection q)
        {
            var f = new MapFilter { DevLinks = q["dev"] != "0", Lan = q["lan"] != "0", Net = q["net"] != "0" };
            string hide = q["hide"];
            if (!string.IsNullOrEmpty(hide))
                f.Exclude = new HashSet<string>(hide.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
            return f;
        }

        private string DnsOf(Conn c) { return c.DnsName ?? ""; }
        private string PtrOf(Conn c) { return !string.IsNullOrEmpty(c.PtrName) ? c.PtrName : (c.HasRemote ? _resolver.ReverseName(c.RemoteIp) : ""); }

        // ---------------------------------------------------------------- pages

        private string Dashboard()
        {
            var owners = _fleet.IpOwners();
            var sites = SiteGroups.Build(_fleet, _rater, owners, DnsOf, PtrOf, true, _acks);
            var devices = _fleet.Devices.Values.OrderBy(d => d.Name).ToList();
            int online = devices.Count(d => d.Online);
            var unsafeSites = sites.Where(s => s.Band == "unsafe" && !s.Acked).Take(12).ToList();
            var links = _fleet.Links();

            var sb = new StringBuilder();
            sb.Append("<div class='cards'>");
            Card(sb, devices.Count.ToString(), "devices (" + online + " online)");
            Card(sb, links.Select(l => l.Client.Id + l.Server.Id).Distinct().Count().ToString(), "device-to-device links");
            Card(sb, sites.Count(s => s.Band == "unsafe" && !s.Acked).ToString(), "sites rated 8–10 (not work-safe)");
            Card(sb, _fleet.Devices.Values.Count(d => d.HasInventory).ToString(), "inventories collected");
            Card(sb, _rater.Rated.ToString(), "websites rated");
            sb.Append("</div>");

            sb.Append(LinkFilterBar());
            sb.Append("<div class='mapwrap'><div class='map' data-map>").Append(SvgMap.Render(_fleet, _resolver, MapFilter.All, _probe, _cfg.MapIdleSeconds)).Append("</div></div>");

            sb.Append("<h2>Devices</h2>");
            sb.Append("<p class='muted'>Tick a device to show it on the map above (all shown by default).</p>");
            sb.Append("<table><tr><th>On map</th><th>Device</th><th>Status</th><th>IP</th><th>User</th><th>Open conns</th><th>Internet hosts</th><th>Risky ports</th><th>Agent</th></tr>");
            foreach (var d in devices)
            {
                var dc = d.Conns.Values.Where(c => c.HasRemote && !c.IsListening && !c.IsUdp).ToList();
                int net = dc.Where(c => Resolver.Scope(c.RemoteIp) == "Internet" && !owners.ContainsKey(c.RemoteIp.ToString())).Select(c => c.RemoteIp.ToString()).Distinct().Count();
                int risky = d.Conns.Values.Count(c => c.Active && c.IsListening && Ui.RiskyPorts.Contains(c.LocalPort) && !IPAddress.IsLoopback(c.LocalIp));
                sb.Append(d.Online ? "<tr>" : "<tr class='off'>");
                sb.Append("<td style='text-align:center'><input type='checkbox' class='nl-dev' value='").Append(E(d.Id)).Append("' checked></td>");
                sb.Append(Td(d.Name, true)).Append("<td>").Append(d.Online ? "<span class='pill ok'>online</span>" : "<span class='pill'>offline</span>").Append("</td>");
                sb.Append(Td(d.MainIp)).Append(Td(d.LoggedOnText)).Append(Td(dc.Count(c => c.Active).ToString())).Append(Td(net.ToString()));
                sb.Append("<td>").Append(risky > 0 ? "<b class='risk'>" + risky + "</b>" : "0").Append("</td>").Append(Td(d.App));
                sb.Append("</tr>");
            }
            sb.Append("</table>");

            if (unsafeSites.Count > 0)
            {
                sb.Append("<h2>Sites not safe for work</h2><table><tr><th>Rating</th><th>Website</th><th>Classification</th><th>Device</th><th>User</th><th></th></tr>");
                foreach (var s in unsafeSites)
                {
                    sb.Append("<tr class='risk-row'>").Append(Td(s.Score.Score + "/10")).Append(Td(s.Website, true)).Append(Td(s.Score.Classification)).Append(Td(s.Device.Name)).Append(Td(s.LoggedOn));
                    sb.Append("<td><a class='ackbtn' href='/ack?key=").Append(Uri.EscapeDataString(s.Key)).Append("'>Acknowledge</a></td></tr>");
                }
                sb.Append("</table>");
            }
            return Page("Dashboard", sb.ToString(), true);
        }

        private string DevicesPage()
        {
            var owners = _fleet.IpOwners();
            var links = _fleet.Links();
            var sb = new StringBuilder("<h2>Devices</h2><table><tr><th>Device</th><th>Status</th><th>Logged-in user(s)</th><th>IP addresses</th><th>Talks directly to</th><th>Open connections</th><th>Internet hosts</th><th>Agent</th><th>Last report</th></tr>");
            foreach (var d in _fleet.Devices.Values.OrderBy(x => x.Name))
            {
                var peers = links.Where(l => l.Client == d || l.Server == d).Select(l => l.Client == d ? l.Server.Name : l.Client.Name).Distinct().OrderBy(x => x);
                var dc = d.Conns.Values.Where(c => c.HasRemote && !c.IsListening && !c.IsUdp).ToList();
                int net = dc.Where(c => Resolver.Scope(c.RemoteIp) == "Internet" && !owners.ContainsKey(c.RemoteIp.ToString())).Select(c => c.RemoteIp.ToString()).Distinct().Count();
                sb.Append(d.Online ? "<tr>" : "<tr class='off'>");
                sb.Append(Td(d.Name, true)).Append(Td(d.Status)).Append(Td(d.LoggedOnText)).Append(Td(string.Join(", ", d.Ips.Take(4))));
                sb.Append(Td(string.Join(", ", peers))).Append(Td(dc.Count(c => c.Active).ToString())).Append(Td(net.ToString())).Append(Td(d.App)).Append(Td(Ui.T(d.LastReport)));
                sb.Append("</tr>");
            }
            sb.Append("</table>");
            return Page("Devices", sb.ToString(), true);
        }

        private string SitesPage()
        {
            var owners = _fleet.IpOwners();
            var sites = SiteGroups.Build(_fleet, _rater, owners, DnsOf, PtrOf, true, _acks);
            var sb = new StringBuilder("<h2>Site ratings</h2>");
            foreach (var band in SiteGroups.BandOrder)
            {
                var all = sites.Where(s => s.Band == band).ToList();
                if (all.Count == 0) continue;
                bool isUnsafe = band == "unsafe";
                var rows = isUnsafe ? all.Where(s => !s.Acked).ToList() : all;
                var acked = isUnsafe ? all.Where(s => s.Acked).ToList() : new List<SiteRow>();

                sb.Append("<h3>").Append(E(SiteGroups.BandTitle[band])).Append(" · ").Append(rows.Count).Append("</h3>");
                if (isUnsafe) sb.Append("<p class='muted'>Acknowledge a site you've reviewed to clear it from this list and the dashboard.</p>");
                SiteTable(sb, rows, isUnsafe, false);

                if (acked.Count > 0)
                {
                    sb.Append("<details class='acked'><summary>Acknowledged · ").Append(acked.Count).Append("</summary>");
                    SiteTable(sb, acked, false, true);
                    sb.Append("</details>");
                }
            }
            return Page("Site ratings", sb.ToString(), true);
        }

        private void SiteTable(StringBuilder sb, List<SiteRow> rows, bool withAck, bool withRestore)
        {
            if (rows.Count == 0) return;
            sb.Append("<table><tr><th>Rating</th><th>Website</th><th>Classification</th><th>Device</th><th>User</th><th>Evidence</th><th>Rated by</th>");
            if (withAck || withRestore) sb.Append("<th></th>");
            sb.Append("</tr>");
            foreach (var s in rows)
            {
                string cls = withRestore ? "off" : s.Score.Security.Length > 0 || s.Score.Score >= 8 ? "risk-row" : s.Score.Score >= 5 ? "warn-row" : "";
                sb.Append("<tr class='").Append(cls).Append("'>").Append(Td(s.RatingText)).Append(Td(s.Website, true)).Append(Td(s.Score.Classification + (s.Score.Security.Length > 0 ? " [RISK: " + s.Score.Security + "]" : "")));
                sb.Append(Td(s.Device.Name)).Append(Td(s.LoggedOn)).Append(Td(s.Evidence)).Append(Td(s.Score.Source));
                if (withAck) sb.Append("<td><a class='ackbtn' href='/ack?key=").Append(Uri.EscapeDataString(s.Key)).Append("'>Acknowledge</a></td>");
                else if (withRestore) sb.Append("<td><a class='ackbtn' href='/unack?key=").Append(Uri.EscapeDataString(s.Key)).Append("'>Restore</a></td>");
                sb.Append("</tr>");
            }
            sb.Append("</table>");
        }

        private string PortsPage()
        {
            var sb = new StringBuilder("<h2>Open ports (network-reachable)</h2><table><tr><th>Device</th><th>Port</th><th>Protocol</th><th>Service</th><th>Process</th><th>Reachable from</th><th>Note</th></tr>");
            foreach (var d in _fleet.Devices.Values.OrderBy(x => x.Name))
                foreach (var c in d.Conns.Values.Where(x => x.Active && x.IsListening && !IPAddress.IsLoopback(x.LocalIp)).OrderBy(x => x.LocalPort))
                {
                    bool risky = Ui.RiskyPorts.Contains(c.LocalPort);
                    sb.Append(risky ? "<tr class='risk-row'>" : "<tr>");
                    sb.Append(Td(d.Name, true)).Append(Td(c.LocalPort.ToString())).Append(Td(c.Proto)).Append(Td(Resolver.Service(c.LocalPort))).Append(Td(c.ProcName)).Append(Td(Ui.Reach(c.LocalIp))).Append(Td(Ui.PortNote(c.LocalPort, false)));
                    sb.Append("</tr>");
                }
            sb.Append("</table>");
            return Page("Open ports", sb.ToString(), true);
        }

        private string ConnectionsPage()
        {
            var owners = _fleet.IpOwners();
            var sb = new StringBuilder("<h2>Connections</h2><table><tr><th>Device</th><th>Process</th><th>User</th><th>Remote IP</th><th>Remote device/host</th><th>Port</th><th>Service</th><th>State</th></tr>");
            foreach (var d in _fleet.Devices.Values.OrderBy(x => x.Name))
                foreach (var c in d.Conns.Values.Where(x => x.Active && x.HasRemote && !x.IsListening && !x.IsUdp).OrderBy(x => x.RemoteIp.ToString()))
                {
                    string remote = Fleet.RemoteName(c, owners);
                    if (remote.Length == 0) remote = !string.IsNullOrEmpty(c.DnsName) ? c.DnsName : PtrOf(c);
                    sb.Append("<tr>").Append(Td(d.Name)).Append(Td(c.ProcName)).Append(Td(c.ProcUser)).Append(Td(c.RemoteIp.ToString())).Append(Td(remote)).Append(Td(c.RemotePort.ToString())).Append(Td(Resolver.Service(c.RemotePort))).Append(Td(c.State)).Append("</tr>");
                }
            sb.Append("</table>");
            return Page("Connections", sb.ToString(), true);
        }

        private string InventoryPage()
        {
            var sb = new StringBuilder("<h2>Inventory (CMDB)</h2><p><a class='btn' href='/cmdb'>Download CMDB CSV files (zip)</a></p>");
            sb.Append("<table><tr><th>Device</th><th>Model</th><th>Serial</th><th>CPU</th><th>RAM</th><th>OS</th><th>Build/patch</th><th>Software</th><th>Hotfixes</th><th>Collected</th></tr>");
            foreach (var d in _fleet.Devices.Values.OrderBy(x => x.Name))
            {
                var i = d.Inventory;
                if (i == null) { sb.Append("<tr class='off'>").Append(Td(d.Name, true)).Append("<td colspan='9'>").Append(d.Online ? "collecting…" : "no data").Append("</td></tr>"); continue; }
                sb.Append("<tr>").Append(Td(d.Name, true)).Append(Td((i.Manufacturer + " " + i.Model).Trim())).Append(Td(i.Serial)).Append(Td(i.Cpu + (i.Cores > 0 ? " (" + i.Cores + "c)" : "")));
                sb.Append(Td(i.RamMB > 0 ? ((i.RamMB + 512) / 1024) + " GB" : "")).Append(Td(i.OsCaption + " " + i.OsRelease)).Append(Td(i.OsBuild)).Append(Td(i.Software.Count.ToString())).Append(Td(i.HotfixCount.ToString())).Append(Td(InvTime(i.CollectedAt)));
                sb.Append("</tr>");
            }
            sb.Append("</table>");
            return Page("Inventory", sb.ToString(), true);
        }

        private string ServicePage(HttpListenerContext ctx)
        {
            Func<Conn, string> dns = c => !string.IsNullOrEmpty(c.DnsName) ? c.DnsName : (c.HasRemote ? _resolver.DnsName(c.RemoteIp) : "");
            Func<Conn, string> ptr = c => !string.IsNullOrEmpty(c.PtrName) ? c.PtrName : (c.HasRemote ? _resolver.ReverseName(c.RemoteIp) : "");

            string dev = ctx.Request.QueryString["dev"];
            string q = ctx.Request.QueryString["q"];
            var sb = new StringBuilder("<h2>Service map</h2>");
            sb.Append("<p class='muted'>Pick a server to see what its services depend on (below) and who calls it (above), with the port at every hop. Click any server in the diagram to re-centre on it and walk the network.</p>");
            sb.Append("<form method='get' action='/service' class='search'><input type='text' name='q' value='").Append(E(q ?? "")).Append("' placeholder='server name, IP or ID…' class='inp'><button class='btn' type='submit'>Search</button></form>");

            Device focal = null;
            if (!string.IsNullOrEmpty(dev)) _fleet.Devices.TryGetValue(dev, out focal);
            else if (!string.IsNullOrEmpty(q))
            {
                var matches = _fleet.Devices.Values.Where(d =>
                    (d.Name ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (d.Id ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (d.MainIp ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                if (matches.Count == 1) focal = matches[0];
                else if (matches.Count > 1)
                {
                    sb.Append("<p class='muted'>").Append(matches.Count).Append(" servers match — pick one:</p><ul class='picker'>");
                    foreach (var d in matches.OrderBy(d => d.Name))
                        sb.Append("<li><a href='/service?dev=").Append(Uri.EscapeDataString(d.Id)).Append("'>").Append(E(d.Name)).Append("</a> <span class='muted'>").Append(E(d.MainIp)).Append("</span></li>");
                    sb.Append("</ul>");
                    return Page("Service map", sb.ToString(), false);
                }
                else sb.Append("<p class='muted'>No server matches “").Append(E(q)).Append("”.</p>");
            }

            if (focal == null)
            {
                // quick-pick the Netlattice devices
                sb.Append("<p class='muted'>Servers running Netlattice:</p><ul class='picker'>");
                foreach (var d in _fleet.Devices.Values.OrderByDescending(d => d.Online).ThenBy(d => d.Name))
                    sb.Append("<li><a href='/service?dev=").Append(Uri.EscapeDataString(d.Id)).Append("'>").Append(E(d.Name)).Append("</a> <span class='muted'>")
                      .Append(E(d.MainIp)).Append(d.Online ? "" : " · offline").Append("</span></li>");
                if (_fleet.Devices.Count == 0) sb.Append("<li class='muted'>No devices are reporting yet.</li>");
                sb.Append("</ul>");
                return Page("Service map", sb.ToString(), false);
            }

            sb.Append("<div class='svcmap'>").Append(ServiceMap.Render(_fleet, _resolver, focal.Id, dns, ptr)).Append("</div>");
            return Page("Service map", sb.ToString(), false);
        }

        private string MapPage()
        {
            return Page("Network map", LinkFilterBar() + "<div class='mapwrap full'><div class='map' data-map>" + SvgMap.Render(_fleet, _resolver, MapFilter.All, _probe, _cfg.MapIdleSeconds) + "</div></div>" +
                "<p class='muted'>Choose which devices appear on the map from the device list on the Dashboard; the choice is remembered here too.</p>", true);
        }

        private static string LinkFilterBar()
        {
            return "<div class='mapflt'><span>Show on map:</span>" +
                   "<label><input type='checkbox' class='nl-flt' value='dev'> Device-to-device links</label>" +
                   "<label><input type='checkbox' class='nl-flt' value='lan'> LAN hosts</label>" +
                   "<label><input type='checkbox' class='nl-flt' value='net'> Internet hosts</label></div>";
        }

        // ---------------------------------------------------------------- settings

        private static string Mask(string v) { return string.IsNullOrEmpty(v) ? "" : "••••••••"; }

        private string SettingsPage(string banner)
        {
            var sb = new StringBuilder();
            sb.Append("<h2>Settings</h2>");
            sb.Append("<p class='muted'>Changes are applied immediately and saved to the config volume, so they survive restarts. " +
                      "Leave a key field blank to keep the current value; type a new value to replace it. " +
                      "These override any environment variables set on the container.</p>");

            // Storage/persistence status — so "my keys vanished after an upgrade" is diagnosable at a glance.
            try
            {
                string cfgFile = System.IO.Path.Combine(Paths.Data, "webconfig.ini");
                bool exists = System.IO.File.Exists(cfgFile);
                if (exists)
                {
                    string when = Ui.TD(System.IO.File.GetLastWriteTime(cfgFile));
                    sb.Append("<div class='note ok'>Settings are saved to <code>").Append(E(cfgFile)).Append("</code> (last written ").Append(when)
                      .Append("). As long as that folder is a <b>persistent host mapping</b>, your keys and alerting survive upgrades and container replacement.</div>");
                }
                else
                {
                    sb.Append("<div class='note warn-note'>No saved settings file yet at <code>").Append(E(cfgFile)).Append("</code>. ")
                      .Append(_cfg.Saved ? "" : "If you have saved settings before and this is empty after an upgrade, the <code>/config</code> folder is <b>not mapped to a persistent host path</b> — that is why rating keys and alerting did not survive. ")
                      .Append("Map <code>/config</code> to a real host folder (the Unraid template default is <code>/mnt/user/appdata/netlattice-collector</code>), or set the keys as container environment variables, which always survive.</div>");
                }
            }
            catch { }

            sb.Append("<form method='post' action='/settings'><div class='panel'>");
            sb.Append("<h3>Website rating sources</h3>");
            sb.Append("<p class='muted'>Sources are tried in this order and the first to classify a site wins. UT1, the family filter and name hints need no keys.</p>");
            sb.Append("<table class='form'>");
            Chk(sb, "UseUt1", "UT1 blocklists", _cfg.UseUt1, "Local category lists — instant, unlimited, no key.");
            Chk(sb, "UseRadar", "Cloudflare Radar", _cfg.UseRadar, "Needs a Cloudflare API token (below). Status: " + E(_rater.RadarStatus));
            Chk(sb, "UseVt", "VirusTotal", _cfg.UseVt, "Needs a VirusTotal API key (below). Status: " + E(_rater.VtStatus));
            Chk(sb, "UseIntel", "Cloudflare domain intelligence", _cfg.UseIntel, "Needs a Cloudflare token + account ID. Status: " + E(_rater.IntelStatus));
            Chk(sb, "UseFamily", "Cloudflare family filter", _cfg.UseFamily, "Tells adult/malware apart with no key.");
            Chk(sb, "UseHints", "Name hints (last resort)", _cfg.UseHints, "Guess from words in the site name; always shown as a guess.");
            sb.Append("</table>");

            sb.Append("<h3>API keys</h3><table class='form'>");
            KeyRow(sb, "CfToken", "Cloudflare API token", _cfg.CfToken, "Radar Read (add Account › Intel › Read to enable domain intelligence). <a href='https://dash.cloudflare.com/profile/api-tokens' target='_blank' rel='noopener'>How to get a token</a>");
            TxtRow(sb, "CfAccount", "Cloudflare account ID", _cfg.CfAccount, false, "Only needed for domain intelligence lookups. <a href='https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/' target='_blank' rel='noopener'>Where's my account ID?</a>");
            KeyRow(sb, "VtKey", "VirusTotal API key", _cfg.VtKey, "<a href='https://www.virustotal.com/gui/join-us' target='_blank' rel='noopener'>Get a free key</a> from your VirusTotal account.");
            KeyRow(sb, "NvdApiKey", "NVD API key (optional)", _cfg.NvdApiKey, "Speeds up CVE version lookups for the exploit warnings. Works without one (slower, cached). <a href='https://nvd.nist.gov/developers/request-an-api-key' target='_blank' rel='noopener'>Request a free key</a>.");
            sb.Append("</table>");
            sb.Append("<p><button class='btn' type='submit'>Save settings</button> " +
                      "<a class='btn ghost' href='/recheck' onclick=\"return confirm('Re-check every site against the current sources?')\">Re-check all sites now</a></p>");
            sb.Append("</div>");

            sb.Append("<div class='panel'><h3>Alerting</h3>");
            sb.Append("<p class='muted'>Forward alerts (risky websites, open ports, watched ports) to a syslog server, to Pushover, or both. Current status: " + E(_syslog.Status) + "</p>");
            sb.Append("<table class='form'>");
            Chk(sb, "SyslogEnabled", "Enable alerting", _cfg.SyslogEnabled, "Master switch. Turn on, then set up a syslog server and/or Pushover below.");
            sb.Append("</table>");

            sb.Append("<h4 style='margin:14px 0 2px'>Syslog server (RFC 5424)</h4><table class='form'>");
            TxtRow(sb, "SyslogHost", "Syslog host", _cfg.SyslogHost, false, "Server IP or hostname. Leave blank to use Pushover only.");
            TxtRow(sb, "SyslogPort", "Syslog port", _cfg.SyslogPort.ToString(), false, "Default 514.");
            SelRow(sb, "SyslogProtocol", "Protocol", _cfg.SyslogProtocol, new[] { "udp", "tcp" });
            sb.Append("</table>");

            sb.Append("<h4 style='margin:14px 0 2px'>Pushover</h4><table class='form'>");
            Chk(sb, "SyslogPushover", "Send to Pushover", _cfg.SyslogPushover, "Push notifications to your phone. <a href='https://pushover.net' target='_blank' rel='noopener'>pushover.net</a>");
            KeyRow(sb, "PushoverToken", "Application token", _cfg.PushoverToken, "Create an application to get its API token. <a href='https://pushover.net/apps/build' target='_blank' rel='noopener'>Create an application</a>");
            KeyRow(sb, "PushoverUser", "User / group key", _cfg.PushoverUser, "Your user key, shown on your <a href='https://pushover.net' target='_blank' rel='noopener'>Pushover dashboard</a>.");
            SelRow(sb, "PushoverMinSev", "Push events rated", _cfg.PushoverMinSev.ToString(), new[] { "1|Alert or worse", "2|Critical or worse", "3|Error or worse", "4|Warning or worse", "5|Notice or worse", "6|everything" });
            sb.Append("</table>");

            sb.Append("<h4 style='margin:14px 0 2px'>What to report</h4><table class='form'>");
            TxtRow(sb, "SyslogSiteMinRating", "Report sites rated ≥", _cfg.SyslogSiteMinRating.ToString(), false, "1–10. e.g. 6 reports questionable sites and worse.");
            SelRow(sb, "SyslogPortsMode", "Open ports", _cfg.SyslogPortsMode.ToString(), new[] { "0|off", "1|all open ports", "2|ports of concern only" });
            TxtRow(sb, "SyslogWatches", "Port watches", _cfg.SyslogWatches, false, "Comma-separated ports that always alert when open, e.g. 23,3389,445.");
            sb.Append("</table>");
            sb.Append("<p><button class='btn' type='submit'>Save settings</button> " +
                      "<a class='btn ghost' href='/alert-test'>Send test alert</a></p></div>");

            sb.Append("<div class='panel'><h3>Database (optional, corporate scale)</h3>");
            sb.Append("<p class='muted'>With a database, the collector keeps bounded per-device/per-user counters instead of live lists, so it scales to many machines coming and going. " +
                      "The file lives on a mapped host volume (outside the container) so it survives container replacement. " +
                      "Leave the path blank to run in memory (the home-tool behaviour).</p>");
            sb.Append("<table class='form'>");
            if (_store != null)
                sb.Append("<tr><td class='lbl'>Status</td><td><span class='pill ok'>enabled</span> &nbsp;<code>").Append(E(_store.Path)).Append("</code></td></tr>");
            else if (!string.IsNullOrEmpty(_dbError))
                sb.Append("<tr><td class='lbl'>Status</td><td><span class='pill bad'>error</span> — could not open the database: ").Append(E(_dbError))
                  .Append(". Check the path is inside a writable, mapped folder (e.g. <code>/config</code>).</td></tr>");
            else
                sb.Append("<tr><td class='lbl'>Status</td><td><span class='pill'>in-memory</span> — no database configured</td></tr>");
            TxtRow(sb, "DbPath", "Database file path", _cfg.DbPath, false, "e.g. <code>/config/netlattice.db</code> — must be inside your mapped <code>/config</code> folder. The database opens as soon as you save; no restart needed.");
            sb.Append("</table>");
            sb.Append("<h4 style='margin:14px 0 2px'>Retention (days, 0 = keep forever)</h4>");
            sb.Append("<p class='muted'>Rows not seen within this many days are pruned nightly, keeping the database small. Each type is independent.</p><table class='form'>");
            TxtRow(sb, "RetainWebsitesDays", "Websites", _cfg.RetainWebsitesDays.ToString(), false, "How long to keep a user→website visit record after it was last seen.");
            TxtRow(sb, "RetainPortsDays", "Ports & connections", _cfg.RetainPortsDays.ToString(), false, "How long to keep an open-port or connection record after it was last seen.");
            TxtRow(sb, "RetainDevicesDays", "Devices", _cfg.RetainDevicesDays.ToString(), false, "A device gone this long is purged entirely, with its ports, connections and inventory.");
            sb.Append("</table><p><button class='btn' type='submit'>Save settings</button></p></div>");

            sb.Append("<div class='panel'><h3>Network discovery</h3>");
            sb.Append("<p class='muted'>For the green “LAN host” nodes on the map — machines that talk to your devices but don't run Netlattice — the collector can do a light probe (reverse-DNS plus a gentle connect-scan of common ports) to guess what each one is. The result shows in the node's hover tooltip on the Dashboard map. This scans only hosts already seen on your own network.</p>");
            sb.Append("<table class='form'>");
            Chk(sb, "ProbeHosts", "Probe LAN hosts for map tooltips", _cfg.ProbeHosts, "Reverse DNS + a short TCP connect-scan of common ports, one host at a time, re-checked every 15 minutes. Turn off to do no active scanning.");
            Chk(sb, "MonitorSelf", "Monitor this server", _cfg.MonitorSelf, "Show the machine this collector runs on as a device — its connections, open ports and the processes behind them. Needs the host's /proc mounted read-only: add a Path mapping <b>/proc → /host/proc</b> (Read Only) to the container." + (_self != null ? " <b>Status:</b> " + E(_self.Status) : ""));
            TxtRow(sb, "MapIdleSeconds", "Show idle connections for (seconds)", _cfg.MapIdleSeconds.ToString(), false, "On the Dashboard map, a connection that has closed or gone idle keeps showing (as a faint dashed line) for this long after it was last active, then drops off. 0 = keep showing until pruned by retention.");
            Chk(sb, "CveWarn", "Warn on exploited software (CISA KEV)", _cfg.CveWarn, "Check each device's installed software against the CISA Known Exploited Vulnerabilities feed and flag software with actively-exploited vulnerabilities on the Inventory page. Advisory — a match means 'patch and verify', since KEV lists no version data." + (_cve != null ? " <b>Feed:</b> " + E(_cve.Status) : ""));
            sb.Append("</table><p><button class='btn' type='submit'>Save settings</button></p></div>");

            sb.Append("</form>");

            return Page("Settings", sb.ToString(), false, banner);
        }

        private static void Chk(StringBuilder sb, string name, string label, bool on, string note)
        {
            sb.Append("<tr><td class='lbl'><label><input type='checkbox' name='").Append(name).Append("' value='1'")
              .Append(on ? " checked" : "").Append("> ").Append(E(label)).Append("</label></td><td class='note'>").Append(note).Append("</td></tr>");
        }
        private static void TxtRow(StringBuilder sb, string name, string label, string val, bool pw, string note)
        {
            sb.Append("<tr><td class='lbl'>").Append(E(label)).Append("</td><td><input type='").Append(pw ? "password" : "text")
              .Append("' name='").Append(name).Append("' value='").Append(E(val)).Append("' class='inp'>")
              .Append(note == null ? "" : "<div class='note'>" + note + "</div>").Append("</td></tr>");
        }
        private static void KeyRow(StringBuilder sb, string name, string label, string val, string note)
        {
            bool set = !string.IsNullOrEmpty(val);
            sb.Append("<tr><td class='lbl'>").Append(E(label)).Append("</td><td><input type='password' name='").Append(name)
              .Append("' value='' placeholder='").Append(set ? "configured — leave blank to keep" : "not set").Append("' class='inp'>")
              .Append("<div class='note'>").Append(note);
            if (set) sb.Append(" <a href='/settings?clear=").Append(name).Append("' class='clear'>clear</a>");
            sb.Append("</div></td></tr>");
        }
        private static void SelRow(StringBuilder sb, string name, string label, string val, string[] opts)
        {
            sb.Append("<tr><td class='lbl'>").Append(E(label)).Append("</td><td><select name='").Append(name).Append("' class='inp'>");
            foreach (var o in opts)
            {
                var parts = o.Split('|'); string v = parts[0], t = parts.Length > 1 ? parts[1] : parts[0];
                sb.Append("<option value='").Append(v).Append("'").Append(v == val ? " selected" : "").Append(">").Append(E(t)).Append("</option>");
            }
            sb.Append("</select></td></tr>");
        }

        private void SettingsRoute(HttpListenerContext ctx)
        {
            if (ctx.Request.HttpMethod == "POST") { SaveSettings(ctx); return; }
            var qs = ctx.Request.QueryString;
            string clear = qs["clear"];
            if (!string.IsNullOrEmpty(clear))
            {
                if (clear == "CfToken") _cfg.CfToken = "";
                else if (clear == "VtKey") _cfg.VtKey = "";
                else if (clear == "NvdApiKey") { _cfg.NvdApiKey = ""; if (_cve != null) _cve.NvdApiKey = ""; }
                else if (clear == "CfAccount") _cfg.CfAccount = "";
                else if (clear == "PushoverToken") _cfg.PushoverToken = "";
                else if (clear == "PushoverUser") _cfg.PushoverUser = "";
                ApplyConfig(); _cfg.Save();
                Redirect(ctx, "/settings?saved=1"); return;
            }
            string banner = qs["saved"] == "1" ? "Settings saved and applied."
                          : qs["rechecked"] == "1" ? "Cleared the ratings cache — every site will be re-checked against the current sources."
                          : qs["tested"] == "1" ? "Test alert sent to the configured destination(s)."
                          : null;
            Html(ctx, SettingsPage(banner));
        }

        private void SaveSettings(HttpListenerContext ctx)
        {
            var f = ReadForm(ctx);
            _cfg.UseUt1 = f.ContainsKey("UseUt1"); _cfg.UseRadar = f.ContainsKey("UseRadar"); _cfg.UseVt = f.ContainsKey("UseVt");
            _cfg.UseIntel = f.ContainsKey("UseIntel"); _cfg.UseFamily = f.ContainsKey("UseFamily"); _cfg.UseHints = f.ContainsKey("UseHints");
            // keys: only replace when a new value is supplied
            if (f.TryGetValue("CfToken", out var t) && t.Trim().Length > 0) _cfg.CfToken = t.Trim();
            if (f.TryGetValue("VtKey", out var vk) && vk.Trim().Length > 0) _cfg.VtKey = vk.Trim();
            if (f.TryGetValue("NvdApiKey", out var nk) && nk.Trim().Length > 0) _cfg.NvdApiKey = nk.Trim();
            if (f.TryGetValue("CfAccount", out var ca)) _cfg.CfAccount = ca.Trim();

            _cfg.SyslogEnabled = f.ContainsKey("SyslogEnabled");
            if (f.TryGetValue("SyslogHost", out var sh)) _cfg.SyslogHost = sh.Trim();
            if (f.TryGetValue("SyslogPort", out var sp) && int.TryParse(sp, out var spi)) _cfg.SyslogPort = spi;
            if (f.TryGetValue("SyslogProtocol", out var pr)) _cfg.SyslogProtocol = pr.Trim();
            if (f.TryGetValue("SyslogSiteMinRating", out var mr) && int.TryParse(mr, out var mri)) _cfg.SyslogSiteMinRating = Math.Max(1, Math.Min(10, mri));
            if (f.TryGetValue("SyslogPortsMode", out var pm) && int.TryParse(pm, out var pmi)) _cfg.SyslogPortsMode = pmi;
            if (f.TryGetValue("SyslogWatches", out var sw)) _cfg.SyslogWatches = sw.Trim();

            _cfg.SyslogPushover = f.ContainsKey("SyslogPushover");
            if (f.TryGetValue("PushoverToken", out var pt) && pt.Trim().Length > 0) _cfg.PushoverToken = pt.Trim();
            if (f.TryGetValue("PushoverUser", out var pu) && pu.Trim().Length > 0) _cfg.PushoverUser = pu.Trim();
            if (f.TryGetValue("PushoverMinSev", out var pms) && int.TryParse(pms, out var pmsi)) _cfg.PushoverMinSev = pmsi;

            string oldDb = _cfg.DbPath;
            if (f.TryGetValue("DbPath", out var dbp)) _cfg.DbPath = dbp.Trim();
            if (f.TryGetValue("RetainWebsitesDays", out var rw) && int.TryParse(rw, out var rwi)) _cfg.RetainWebsitesDays = Math.Max(0, rwi);
            if (f.TryGetValue("RetainPortsDays", out var rp2) && int.TryParse(rp2, out var rpi)) _cfg.RetainPortsDays = Math.Max(0, rpi);
            if (f.TryGetValue("RetainDevicesDays", out var rd) && int.TryParse(rd, out var rdi)) _cfg.RetainDevicesDays = Math.Max(0, rdi);

            _cfg.ProbeHosts = f.ContainsKey("ProbeHosts");
            if (_probe != null) _probe.Enabled = _cfg.ProbeHosts;
            _cfg.MonitorSelf = f.ContainsKey("MonitorSelf");
            if (_self != null) _self.Enabled = _cfg.MonitorSelf;
            if (f.TryGetValue("MapIdleSeconds", out var mis) && int.TryParse(mis, out var misv)) _cfg.MapIdleSeconds = Math.Max(0, misv);
            bool cveWas = _cfg.CveWarn;
            _cfg.CveWarn = f.ContainsKey("CveWarn");
            if (_cve != null)
            {
                _cve.Enabled = _cfg.CveWarn;
                _cve.NvdApiKey = _cfg.NvdApiKey;
                if (_cfg.CveWarn && !cveWas) new System.Threading.Thread(() => { try { _cve.Refresh(); } catch { } }) { IsBackground = true }.Start();
            }

            ApplyConfig();
            _cfg.Save();
            ReconcileDatabase(oldDb);
            Redirect(ctx, "/settings?saved=1");
        }

        private string _dbError;   // last error from opening the database via the UI, shown on Settings

        /// <summary>Open, close or re-point the database to match the saved path — live, without a restart.</summary>
        private void ReconcileDatabase(string oldPath)
        {
            if (_holder == null) return;
            string newPath = (_cfg.DbPath ?? "").Trim();

            if (newPath.Length == 0)   // disabled
            {
                var old = _holder.Store;
                if (old != null)
                {
                    _holder.Store = null; _syslog.DurableGate = null;
                    try { old.Dispose(); } catch { }
                    Program.Log("database disabled via Settings — now running in-memory");
                }
                _dbError = null;
                return;
            }

            // enable, or re-point to a new path
            if (_holder.Store != null && string.Equals(_holder.Store.Path, newPath, StringComparison.Ordinal)) { _dbError = null; return; }
            Store ns;
            try { ns = new Store(newPath); }
            catch (Exception ex) { _dbError = ex.Message; Program.Log("could not open database at " + newPath + " (" + ex.Message + ")"); return; }
            var prev = _holder.Store;
            _holder.Store = ns; _syslog.DurableGate = ns.AlertOnce; _dbError = null;
            if (prev != null) { try { prev.Dispose(); } catch { } }
            // seed it immediately from the current live state so the pages aren't empty until the next flush
            try
            {
                Func<Conn, string> dns = c => !string.IsNullOrEmpty(c.DnsName) ? c.DnsName : (c.HasRemote ? _resolver.DnsName(c.RemoteIp) : "");
                Func<Conn, string> ptr = c => !string.IsNullOrEmpty(c.PtrName) ? c.PtrName : (c.HasRemote ? _resolver.ReverseName(c.RemoteIp) : "");
                ns.Flush(_fleet, _rater, _fleet.IpOwners(), dns, ptr);
            }
            catch { }
            Program.Log("database ENABLED via Settings -> " + ns.Path);
        }

        /// <summary>Push the current config into the live rater and syslog reporter.</summary>
        private void ApplyConfig()
        {
            _rater.UseUt1 = _cfg.UseUt1; _rater.UseRadar = _cfg.UseRadar; _rater.UseVt = _cfg.UseVt;
            _rater.UseIntel = _cfg.UseIntel; _rater.UseFamily = _cfg.UseFamily; _rater.UseHints = _cfg.UseHints;
            _rater.Configure(_cfg.CfToken, _cfg.CfAccount, _cfg.VtKey);
            _syslog.Apply(_cfg.ToSyslog());
        }

        private Dictionary<string, string> ReadForm(HttpListenerContext ctx)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string body;
            using (var r = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding)) body = r.ReadToEnd();
            foreach (var pair in body.Split('&'))
            {
                if (pair.Length == 0) continue;
                int eq = pair.IndexOf('=');
                string k = eq >= 0 ? pair.Substring(0, eq) : pair;
                string v = eq >= 0 ? pair.Substring(eq + 1) : "";
                d[Uri.UnescapeDataString(k.Replace('+', ' '))] = Uri.UnescapeDataString(v.Replace('+', ' '));
            }
            return d;
        }

        private static string AckReturn(HttpListenerContext ctx)
        {
            string r = ctx.Request.Headers["Referer"];
            if (!string.IsNullOrEmpty(r)) { try { return new Uri(r).PathAndQuery; } catch { } }
            return "/sites";
        }

        private static void Redirect(HttpListenerContext ctx, string to)
        {
            ctx.Response.StatusCode = 303;
            ctx.Response.AddHeader("Location", to);
            ctx.Response.OutputStream.Close();
        }

        private void Cmdb(HttpListenerContext ctx)
        {
            if (CmdbExport.DeviceCount(_fleet) == 0) { Html(ctx, Page("CMDB", "<h2>CMDB export</h2><p>No inventory has been collected yet. The collector asks each device for its inventory on first contact; check back shortly.</p>", false)); return; }
            string dir = CmdbExport.Write(_fleet, Path.Combine(_cfg.DataDir, "cmdb"));
            byte[] zip = ZipFolder(dir);
            ctx.Response.ContentType = "application/zip";
            ctx.Response.AddHeader("Content-Disposition", "attachment; filename=\"netlattice-cmdb.zip\"");
            ctx.Response.OutputStream.Write(zip, 0, zip.Length);
            ctx.Response.OutputStream.Close();
        }

        private static byte[] ZipFolder(string dir)
        {
            string tmp = dir + ".zip";
            if (File.Exists(tmp)) File.Delete(tmp);
            System.IO.Compression.ZipFile.CreateFromDirectory(dir, tmp);
            var bytes = File.ReadAllBytes(tmp);
            try { File.Delete(tmp); } catch { }
            return bytes;
        }

        private string StateJson()
        {
            var owners = _fleet.IpOwners();
            var sites = SiteGroups.Build(_fleet, _rater, owners, DnsOf, PtrOf, true);
            var state = new
            {
                collector = Environment.MachineName,
                generated = DateTime.UtcNow.ToString("o"),
                devices = _fleet.Devices.Values.Select(d => new
                {
                    name = d.Name, id = d.Id, online = d.Online, ips = d.Ips.ToArray(), user = d.LoggedOnText, agent = d.App,
                    openConnections = d.Conns.Values.Count(c => c.Active && c.HasRemote && !c.IsListening),
                    inventory = d.Inventory == null ? null : new { d.Inventory.Model, d.Inventory.Serial, d.Inventory.Cpu, d.Inventory.RamMB, os = d.Inventory.OsCaption, build = d.Inventory.OsBuild, software = d.Inventory.Software.Count },
                }).ToArray(),
                sites = sites.Where(s => s.Band == "unsafe" || s.Band == "questionable").Select(s => new { s.Website, device = s.Device.Name, rating = s.Score.Score, classification = s.Score.Classification, s.Score.Security, user = s.LoggedOn }).ToArray(),
            };
            return Json.Serialize(state);
        }

        // ---------------------------------------------------------------- html helpers

        private string Page(string title, string body, bool refresh, string banner = null)
        {
            var nav = _store != null
                ? new[] { "/|Dashboard", "/devices|Devices", "/sites|Site ratings", "/connections|Connections", "/ports|Open ports", "/service|Service map", "/inventory|Inventory", "/settings|Settings", "/report|Full report", "https://github.com/CaffeineFuelledCoders/netlattice/tree/main/agent|Add a PC" }
                : new[] { "/|Dashboard", "/devices|Devices", "/sites|Site ratings", "/connections|Connections", "/ports|Open ports", "/service|Service map", "/inventory|Inventory", "/map|Map", "/settings|Settings", "/report|Full report", "https://github.com/CaffeineFuelledCoders/netlattice/tree/main/agent|Add a PC" };
            var sb = new StringBuilder();
            sb.Append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Netlattice · ").Append(E(title)).Append("</title>");
            sb.Append("<meta name='viewport' content='width=device-width, initial-scale=1'>");
            if (refresh) sb.Append("<meta http-equiv='refresh' content='15'>");
            sb.Append("<link rel='icon' type='image/png' href='/icon.png'>");
            sb.Append("<script src='/mapfilter.js' defer></script>");
            sb.Append("<link rel='stylesheet' href='/style.css'></head><body>");
            sb.Append("<header><span class='logo'>Netlattice</span> <span class='sub'>Collector · Docker</span>");
            sb.Append("<span class='up'>uptime ").Append(Uptime()).Append("</span></header><nav>");
            foreach (var n in nav) { var p = n.Split('|'); bool ext = p[0] == "/report" || p[0].StartsWith("http"); sb.Append("<a href='").Append(p[0]).Append(ext ? "' target='_blank' rel='noopener'>" : "'>").Append(E(p[1])).Append("</a>"); }
            sb.Append("</nav><main>");
            if (!string.IsNullOrEmpty(banner)) sb.Append("<div class='banner'>").Append(E(banner)).Append("</div>");
            sb.Append(body).Append("</main>");
            sb.Append("<footer>© 2026 Caffeine Coders · Netlattice ").Append(E(Brand.Version)).Append(" · listening for agents on port ").Append(_cfg.IngestPort).Append("</footer></body></html>");
            return sb.ToString();
        }

        private string Uptime() { var t = DateTime.Now - _started; return t.TotalDays >= 1 ? (int)t.TotalDays + "d " + t.Hours + "h" : t.Hours + "h " + t.Minutes + "m"; }
        private static void Card(StringBuilder sb, string big, string label) { sb.Append("<div class='card'><b>").Append(E(big)).Append("</b><span>").Append(E(label)).Append("</span></div>"); }
        private static string Td(string s, bool bold = false) { return bold ? "<td><b>" + E(s) + "</b></td>" : "<td>" + E(s) + "</td>"; }
        private static string E(string s) { return (s ?? "").Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;"); }
        private static string InvTime(string iso) { DateTime d; return DateTime.TryParse(iso, CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out d) ? Ui.T(d.ToLocalTime()) : ""; }

        private static void SendBytes(HttpListenerContext ctx, byte[] bytes, string type)
        {
            ctx.Response.ContentType = type;
            ctx.Response.ContentLength64 = bytes.Length;
            ctx.Response.AddHeader("Cache-Control", "max-age=86400");
            ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
            ctx.Response.OutputStream.Close();
        }

        private static void Html(HttpListenerContext ctx, string html) { Send(ctx, html, "text/html; charset=utf-8"); }
        private static void Send(HttpListenerContext ctx, string body, string type)
        {
            var bytes = Encoding.UTF8.GetBytes(body ?? "");
            ctx.Response.ContentType = type;
            ctx.Response.ContentLength64 = bytes.Length;
            ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
            ctx.Response.OutputStream.Close();
        }

        public void Stop() { _stop = true; try { _listener.Stop(); } catch { } }

        private const string Css = @"
:root{--bg:#f6f8fc;--ink:#1d2433;--grey:#5b6577;--line:#e3e8f0;--blue:#2a6eff;--dev:#2e6eb4}
*{box-sizing:border-box}body{font-family:'Segoe UI',Arial,sans-serif;margin:0;color:var(--ink);background:var(--bg)}
header{background:#0e1e3c;color:#fff;padding:10px 20px;display:flex;align-items:baseline;gap:12px}
header .logo{font-weight:700;font-size:20px;color:#6aa9ff}header .sub{color:#9fb3cc;font-size:13px}header .up{margin-left:auto;color:#9fb3cc;font-size:13px}
nav{background:#14263c;padding:0 12px;display:flex;flex-wrap:wrap}
nav a{color:#cdd8ea;text-decoration:none;padding:10px 14px;font-size:14px}nav a:hover{background:#1d3356;color:#fff}
.invgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:16px;align-items:start;margin:10px 0}
.invbox{border:1px solid #d7dde8;border-radius:8px;overflow:hidden;background:#fff}
.invbox .bnr{background:#14263c;color:#fff;font-weight:600;padding:9px 14px;font-size:15px}
.invbox .row{display:flex;justify-content:space-between;gap:16px;padding:9px 14px;border-top:1px solid #eef1f6}
.invbox .row:first-of-type{border-top:none}
.invbox .row .k{color:#5b6472}
.invbox .row .v{color:#1a2230;text-align:right;font-weight:500}
.invbox .row .v.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px;font-weight:600}
.cvebox{border:1px solid #d7dde8;border-radius:8px;overflow:hidden;margin:0 0 16px;background:#fff}
.cvebox .bnr{padding:9px 14px;font-weight:600;color:#fff;background:#14263c}
.cvebox.warn .bnr{background:#7a2d2d}
.cvebox.ok .bnr{background:#1f5130}
.cvebox .crow{padding:10px 14px;border-top:1px solid #eef1f6}
.cvetbl{width:100%;border-collapse:collapse}
.cvetbl th,.cvetbl td{text-align:left;padding:8px 14px;border-top:1px solid #eef1f6;font-size:14px}
.cvetbl th{color:#5b6472;font-weight:600}
.pill{display:inline-block;background:#7a2d2d;color:#fff;border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;white-space:nowrap}
.pill.ransom{background:#9a1c1c}
tr.swflag td{background:#fdf0f0}
td.mono,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
main{max-width:1300px;margin:0 auto;padding:18px 20px 60px}
h2{font-size:20px;margin:26px 0 8px}h3{font-size:15px;margin:18px 0 6px;color:#2b3a55}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0}
.card{border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:140px;background:#fff}
.card b{display:block;font-size:26px;color:var(--blue)}.card span{font-size:12px;color:var(--grey)}
table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0 10px;background:#fff}
th{background:#eef2f8;text-align:left;padding:6px 9px;border-bottom:1px solid #d5dce8;white-space:nowrap}
td{padding:5px 9px;border-bottom:1px solid #eef1f6;vertical-align:top}
tr.off td{color:#8a93a3}tr.risk-row td{background:#ffe9e9}tr.warn-row td{background:#fff6dc}.risk{color:#a11}
.pill{display:inline-block;padding:1px 8px;border-radius:9px;font-size:11px;background:#eee;color:#666}.pill.ok{background:#e6f4ea;color:#1e7b34}.pill.bad{background:#fbe9e9;color:#a11}
.mapwrap{margin:14px 0;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:#0e1420}
.mapwrap .map{width:100%;display:block}.mapwrap .map svg{width:100%;height:auto;display:block}.mapwrap.full .map svg{min-height:70vh}
.btn{display:inline-block;background:var(--blue);color:#fff;text-decoration:none;padding:8px 16px;border-radius:7px;font-size:14px}
footer{max-width:1300px;margin:0 auto;padding:16px 20px;color:var(--grey);font-size:12px;border-top:1px solid var(--line)}
.muted{color:var(--grey);font-size:13px;margin:6px 0 10px;max-width:760px}
.banner{background:#e6f4ea;border:1px solid #bfe3ca;color:#1e7b34;padding:9px 14px;border-radius:7px;margin:4px 0 14px;font-size:14px}
.panel{border:1px solid var(--line);border-radius:10px;padding:6px 18px 16px;margin:14px 0;background:#fff;max-width:900px}
table.form{width:100%;border:none;background:transparent}
table.form td{border:none;padding:7px 8px;vertical-align:top}
table.form td.lbl{width:230px;font-weight:600;color:#2b3a55;white-space:normal}
table.form td.note,.note{color:var(--grey);font-size:12px;font-weight:400}
div.note{display:block;padding:9px 12px;border-radius:6px;margin:10px 0;font-size:13px;line-height:1.4}
div.note.ok{background:#e9f5ee;border:1px solid #bfe3cc;color:#1e5e34}
div.note.warn-note{background:#fdf3e3;border:1px solid #f0d9ad;color:#7a5600}
.inp{width:360px;max-width:100%;padding:6px 8px;border:1px solid #c9d2e0;border-radius:6px;font-size:14px}
select.inp{width:376px}
.btn.ghost{background:#eef2f8;color:var(--blue);border:1px solid #cfe0ff}
.clear{color:#a11;text-decoration:none}.clear:hover{text-decoration:underline}
form h3{margin:14px 0 4px}
.mapflt{display:flex;flex-wrap:wrap;gap:16px;align-items:center;margin:14px 0 6px;font-size:13px;color:var(--ink)}
.mapflt span{color:var(--grey);font-weight:600}
.mapflt label{display:inline-flex;align-items:center;gap:5px;cursor:pointer}
.ackbtn{display:inline-block;padding:2px 10px;border:1px solid #cfd8e6;border-radius:6px;background:#fff;color:var(--blue);text-decoration:none;font-size:12px;white-space:nowrap}
.ackbtn:hover{background:#eef3fb}
details.acked{margin:4px 0 14px}
details.acked summary{cursor:pointer;color:var(--grey);font-size:13px;margin:4px 0}
td.warn,span.warn{color:#9a6b00;font-weight:600}
.svcmap{margin:10px 0;border:1px solid var(--line);border-radius:10px;background:#0b0f17;overflow:auto;max-height:82vh}
.svcmap svg{display:block}
a.mini{font-size:12px;color:#a11;text-decoration:none;border:1px solid #e3b7b7;border-radius:4px;padding:1px 6px;margin-left:4px}
a.mini:hover{background:#fbeaea}
form.search{display:flex;gap:8px;align-items:center;margin:8px 0 12px}
form.search .inp{width:340px}
.twocol{display:flex;flex-wrap:wrap;gap:28px}.twocol>div{flex:1;min-width:300px}
.twocol h3{margin-top:4px}
ul.picker{margin:6px 0 14px;padding-left:18px}ul.picker li{margin:3px 0}
table.kv{max-width:760px}table.kv td.lbl{width:200px;font-weight:600;color:#2b3a55}
code{background:#eef2f8;padding:1px 5px;border-radius:4px;font-size:12px}
";

        private const string MapFilterJs = @"
(function(){
  function load(){ try{return JSON.parse(localStorage.getItem('nl_mapfilter'))||{};}catch(e){return {};} }
  function save(s){ try{localStorage.setItem('nl_mapfilter',JSON.stringify(s));}catch(e){} }
  function apply(){
    var s=load();
    if(s.dev===undefined)s.dev=1; if(s.lan===undefined)s.lan=1; if(s.net===undefined)s.net=1;
    var hide=s.hide||[];
    document.querySelectorAll('.nl-flt').forEach(function(c){ c.checked = !!s[c.value]; });
    document.querySelectorAll('.nl-dev').forEach(function(c){ c.checked = hide.indexOf(c.value)<0; });
    var q='dev='+(s.dev?1:0)+'&lan='+(s.lan?1:0)+'&net='+(s.net?1:0);
    if(hide.length) q+='&hide='+hide.map(encodeURIComponent).join(',');
    document.querySelectorAll('[data-map]').forEach(function(el){ fetch('/map.svg?'+q).then(function(r){return r.text();}).then(function(t){ el.innerHTML=t; }).catch(function(){}); });
  }
  function onchange(){
    var s=load();
    document.querySelectorAll('.nl-flt').forEach(function(c){ s[c.value]=c.checked?1:0; });
    var devs=document.querySelectorAll('.nl-dev');
    if(devs.length){ var hide=[]; devs.forEach(function(c){ if(!c.checked)hide.push(c.value); }); s.hide=hide; }
    save(s); apply();
  }
  document.addEventListener('change',function(e){ var t=e.target; if(t&&t.classList&&(t.classList.contains('nl-flt')||t.classList.contains('nl-dev'))) onchange(); });
  if(document.readyState!=='loading') apply(); else document.addEventListener('DOMContentLoaded',apply);
})();
";
    }
}

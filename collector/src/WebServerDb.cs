using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// Database-backed web views, used only when SQLite persistence is enabled. At corporate scale the live
    /// in-memory lists would grow without bound and churn as machines come and go, so these pages read the
    /// bounded aggregate tables instead and are driven by search (by device, user or website). When no
    /// database is configured the collector uses the original in-memory pages in WebServer.cs unchanged.
    /// </summary>
    internal sealed partial class WebServer
    {
        // -------- small shared helpers for the DB pages --------

        private static string Dt(string iso)
        {
            DateTime d;
            return DateTime.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out d) ? Ui.TD(d.ToLocalTime()) : "";
        }

        // Parse a stored ISO (UTC) timestamp; DateTime.MinValue if unparseable.
        private static DateTime Parse(string iso)
        {
            DateTime d;
            return DateTime.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out d) ? d.ToUniversalTime() : DateTime.MinValue;
        }

        // Short "how long ago" for a stored ISO timestamp, e.g. "3d ago", "just now".
        private static string Ago(string iso)
        {
            var d = Parse(iso);
            if (d == DateTime.MinValue) return "";
            var span = DateTime.UtcNow - d;
            if (span.TotalSeconds < 90) return "just now";
            if (span.TotalMinutes < 90) return (int)span.TotalMinutes + "m ago";
            if (span.TotalHours < 36) return (int)span.TotalHours + "h ago";
            return (int)span.TotalDays + "d ago";
        }

        // A device whose last report is older than this is treated as "not reporting now" (a likely ghost).
        private const double StaleMinutes = 10;
        private static bool IsStale(string lastSeenIso)
        {
            var d = Parse(lastSeenIso);
            return d == DateTime.MinValue || (DateTime.UtcNow - d).TotalMinutes > StaleMinutes;
        }

        private static string RatingCell(string rating)
        {
            int r; if (!int.TryParse(rating, out r) || r < 1) return "<td class='muted'>—</td>";
            string cls = r >= 8 ? "risk" : r >= 5 ? "warn" : "";
            return "<td" + (cls.Length > 0 ? " class='" + cls + "'" : "") + "><b>" + r + "/10</b></td>";
        }

        private static string SearchForm(string action, string field, string placeholder, string value, string extraHidden = null)
        {
            return "<form method='get' action='" + action + "' class='search'>" +
                   (extraHidden ?? "") +
                   "<input type='text' name='" + field + "' value='" + E(value ?? "") + "' placeholder='" + E(placeholder) + "' class='inp'>" +
                   "<button class='btn' type='submit'>Search</button></form>";
        }

        // Resolve a device from ?dev=<id> or ?q=<name>. Returns the device id to show, or null and sets
        // pickerOrMsg to either a chooser (several matches) or a message (none / nothing searched yet).
        private string ResolveDevice(System.Collections.Specialized.NameValueCollection qs, string baseUrl, out string pickerOrMsg)
        {
            pickerOrMsg = null;
            string dev = qs["dev"];
            if (!string.IsNullOrEmpty(dev)) return dev;
            string q = qs["q"];
            if (string.IsNullOrEmpty(q)) { pickerOrMsg = "<p class='muted'>Search for a device by name, IP or ID.</p>"; return null; }
            var matches = _store.DeviceSearch(q);   // id,name,last_ip,last_user,last_logon,app,shares_history,last_seen
            if (matches.Count == 0) { pickerOrMsg = "<p class='muted'>No device matches “" + E(q) + "”.</p>"; return null; }
            if (matches.Count == 1) return matches[0][0];
            var sb = new StringBuilder("<p class='muted'>" + matches.Count + " devices match — pick one. A <b>stale</b> entry is an old identity (e.g. a re-installed PC) and can be forgotten:</p><ul class='picker'>");
            foreach (var m in matches)
            {
                bool stale = IsStale(m[7]);
                sb.Append("<li><a href='").Append(baseUrl).Append("?dev=").Append(Uri.EscapeDataString(m[0])).Append("'>").Append(E(m[1])).Append("</a> <span class='muted'>")
                  .Append(E(Short(m[0]))).Append(" · last seen ").Append(Ago(m[7])).Append("</span>")
                  .Append(stale ? " <span class='warn'>stale</span> <a class='mini' href='/forget?dev=" + Uri.EscapeDataString(m[0]) + "'>forget</a>" : "")
                  .Append("</li>");
            }
            sb.Append("</ul>");
            pickerOrMsg = sb.ToString();
            return null;
        }

        private string[] DeviceRow(string id) => _store.DeviceSearch(id).FirstOrDefault(r => r[0] == id);

        private string DeviceName(string id)
        {
            var m = DeviceRow(id);
            return m != null ? m[1] : id;
        }

        // Heading for a device-detail page: name, short id, a stale marker, and a forget link.
        private string DeviceHeaderHtml(string dev)
        {
            var m = DeviceRow(dev);
            string name = m != null ? m[1] : dev;
            string stale = (m != null && IsStale(m[7])) ? " <span class='warn'>· stale (" + Ago(m[7]) + ")</span>" : "";
            return "<h3>" + E(name) + " <span class='muted' title='" + E(dev) + "'>" + E(Short(dev)) + "</span>" + stale +
                   " &nbsp;<a class='mini' href='/forget?dev=" + Uri.EscapeDataString(dev) + "'>forget</a></h3>";
        }

        // ---------------------------------------------------------------- Devices (last 10 + search)

        private string DevicesPageDb(HttpListenerContext ctx)
        {
            string q = ctx.Request.QueryString["q"];
            var sb = new StringBuilder("<h2>Devices</h2>");
            if (ctx.Request.QueryString["forgot"] == "1")
                sb.Append("<div class='note ok'>Device forgotten — its ports, connections and inventory were removed.</div>");
            sb.Append(SearchForm("/devices", "q", "device name, IP, ID or user…", q));
            var rows = string.IsNullOrEmpty(q) ? _store.DevicesRecent(10) : _store.DeviceSearch(q);
            sb.Append("<p class='muted'>").Append(string.IsNullOrEmpty(q)
                ? "Last 10 devices to log on. A device marked <b>stale</b> has stopped reporting — if a PC shows twice (e.g. after a re-install gave it a new ID), the stale one is the old identity and can be forgotten."
                : rows.Count + " match(es).").Append("</p>");
            sb.Append("<table><tr><th>Device</th><th>ID</th><th>Status</th><th>Last user</th><th>IP</th><th>Agent</th><th>History</th><th>Last seen</th><th></th></tr>");
            foreach (var r in rows)
            {
                // r: id,name,last_ip,last_user,last_logon,app,shares_history,last_seen
                bool stale = IsStale(r[7]);
                sb.Append(stale ? "<tr class='warn-row'>" : "<tr>");
                sb.Append(Td(r[1], true)).Append("<td class='muted' title='").Append(E(r[0])).Append("'>").Append(E(Short(r[0]))).Append("</td>");
                sb.Append(stale ? "<td class='warn'>stale</td>" : "<td>active</td>");
                sb.Append(Td(r[3])).Append(Td(r[2])).Append(Td(r[5])).Append(Td(r[6] == "1" ? "yes" : "no"));
                sb.Append("<td>").Append(E(Dt(r[7]))).Append(" <span class='muted'>(").Append(Ago(r[7])).Append(")</span></td>");
                sb.Append("<td><a class='mini' href='/forget?dev=").Append(Uri.EscapeDataString(r[0])).Append("'>forget</a></td></tr>");
            }
            if (rows.Count == 0) sb.Append("<tr><td colspan='9' class='muted'>none</td></tr>");
            sb.Append("</table>");
            return Page("Devices", sb.ToString(), false);
        }

        private static string Short(string id) => string.IsNullOrEmpty(id) ? "" : (id.Length > 10 ? id.Substring(0, 10) + "…" : id);

        private string ForgetDevicePage(HttpListenerContext ctx)
        {
            string dev = ctx.Request.QueryString["dev"] ?? "";
            string name = DeviceName(dev);
            var sb = new StringBuilder("<h2>Forget device</h2>");
            sb.Append("<p>Remove <b>").Append(E(name)).Append("</b> <span class='muted'>(").Append(E(dev)).Append(")</span> from the database?</p>");
            sb.Append("<p class='muted'>This permanently deletes its stored <b>ports, connections and inventory</b>. It does not touch website-visit history (that is kept per user, not per device). " +
                      "If the device is still running an agent it will re-register from scratch on its next report — the collector re-requests a fresh inventory — so only forget a device you know is gone, such as the stale half of a duplicate.</p>");
            sb.Append("<p><a class='btn' href='/forget?confirm=1&dev=").Append(Uri.EscapeDataString(dev)).Append("'>Forget device</a> ");
            sb.Append("<a class='btn ghost' href='/devices'>Cancel</a></p>");
            return Page("Forget device", sb.ToString(), false);
        }

        /// <summary>Forget a device completely: delete its stored rows, evict the live in-memory copy so a
        /// stale snapshot isn't re-flushed, and reset the inventory handshake so a still-reporting agent is
        /// cleanly re-asked for inventory on its next report (otherwise HaveInventory[id] lingers and the
        /// collector never re-requests, leaving the device back but with an empty inventory).</summary>
        private void ForgetDevice(string id)
        {
            if (string.IsNullOrEmpty(id)) return;
            lock (_fleet.Sync)
            {
                _store.ForgetDevice(id);
                _fleet.Devices.Remove(id);
            }
            if (_server != null)
            {
                byte b;
                _server.HaveInventory.TryRemove(id, out b);
                _server.WantInventory.TryRemove(id, out b);
            }
        }

        // ---------------------------------------------------------------- Site ratings (user / website search)

        private string SitesPageDb(HttpListenerContext ctx)
        {
            string user = ctx.Request.QueryString["user"];
            string site = ctx.Request.QueryString["site"];
            var sb = new StringBuilder("<h2>Site ratings</h2>");
            sb.Append("<div class='twocol'>");
            sb.Append("<div><h3>Where has a user been?</h3>").Append(SearchForm("/sites", "user", "user name…", user)).Append("</div>");
            sb.Append("<div><h3>Who visited a website?</h3>").Append(SearchForm("/sites", "site", "website…", site)).Append("</div>");
            sb.Append("</div>");

            if (!string.IsNullOrEmpty(user))
            {
                var rows = _store.WebByUser(user);
                sb.Append("<h3>Sites visited by “").Append(E(user)).Append("” · ").Append(rows.Count).Append("</h3>");
                sb.Append("<table><tr><th>Rating</th><th>Website</th><th>Classification</th><th>Security</th><th>Visits</th><th>Last device</th><th>First seen</th><th>Last seen</th></tr>");
                foreach (var r in rows) // site,visits,rating,class,security,last_device,first_seen,last_seen
                {
                    sb.Append(RowClass(r[2], r[4])).Append(RatingCell(r[2])).Append(Td(r[0], true)).Append(Td(r[3])).Append(Td(r[4]))
                      .Append(Td(r[1])).Append(Td(r[5])).Append(Td(Dt(r[6]))).Append(Td(Dt(r[7]))).Append("</tr>");
                }
                if (rows.Count == 0) sb.Append("<tr><td colspan='8' class='muted'>none</td></tr>");
                sb.Append("</table>");
            }
            if (!string.IsNullOrEmpty(site))
            {
                var rows = _store.WebBySite(site);
                sb.Append("<h3>Users who visited “").Append(E(site)).Append("” · ").Append(rows.Count).Append("</h3>");
                sb.Append("<table><tr><th>Rating</th><th>User</th><th>Classification</th><th>Security</th><th>Visits</th><th>Last device</th><th>First seen</th><th>Last seen</th></tr>");
                foreach (var r in rows) // user,visits,rating,class,security,last_device,first_seen,last_seen
                {
                    sb.Append(RowClass(r[2], r[4])).Append(RatingCell(r[2])).Append(Td(r[0], true)).Append(Td(r[3])).Append(Td(r[4]))
                      .Append(Td(r[1])).Append(Td(r[5])).Append(Td(Dt(r[6]))).Append(Td(Dt(r[7]))).Append("</tr>");
                }
                if (rows.Count == 0) sb.Append("<tr><td colspan='8' class='muted'>none</td></tr>");
                sb.Append("</table>");
            }

            // No search entered: show what's actually stored, so the data is visible and searchable terms obvious.
            if (string.IsNullOrEmpty(user) && string.IsNullOrEmpty(site))
            {
                long total = _store.WebCount();
                if (total == 0)
                {
                    sb.Append("<p class='muted'>No website visits have been recorded yet. Website history comes from the agents: each must have " +
                              "<b>browser-history sharing enabled</b> (the service reads all users' browsers as LocalSystem; the desktop agent reads the signed-in user's). " +
                              "If alerts on risky sites are working but nothing shows here, give it a minute for the next database flush.</p>");
                }
                else
                {
                    var rows = _store.TopSites(100);
                    sb.Append("<h3>Most notable sites · showing ").Append(rows.Count).Append(" of ").Append(total).Append("</h3>");
                    sb.Append("<p class='muted'>Worst-rated first. Search above by user or website to narrow down.</p>");
                    sb.Append("<table><tr><th>Rating</th><th>User</th><th>Website</th><th>Classification</th><th>Security</th><th>Visits</th><th>Last device</th><th>Last seen</th></tr>");
                    foreach (var r in rows) // user,site,visits,rating,class,security,last_device,first_seen,last_seen
                    {
                        sb.Append(RowClass(r[3], r[5])).Append(RatingCell(r[3])).Append(Td(r[0], true)).Append(Td(r[1], true)).Append(Td(r[4])).Append(Td(r[5]))
                          .Append(Td(r[2])).Append(Td(r[6])).Append(Td(Dt(r[8]))).Append("</tr>");
                    }
                    sb.Append("</table>");
                }
            }
            return Page("Site ratings", sb.ToString(), false);
        }

        private static string RowClass(string rating, string security)
        {
            int r; int.TryParse(rating, out r);
            bool sec = !string.IsNullOrEmpty(security);
            string cls = sec || r >= 8 ? "risk-row" : r >= 5 ? "warn-row" : "";
            return "<tr class='" + cls + "'>";
        }

        // ---------------------------------------------------------------- Open ports (device search)

        private string PortsPageDb(HttpListenerContext ctx)
        {
            var sb = new StringBuilder("<h2>Open ports</h2>");
            sb.Append(SearchForm("/ports", "q", "device name, IP or ID…", ctx.Request.QueryString["q"]));
            string picker; string dev = ResolveDevice(ctx.Request.QueryString, "/ports", out picker);
            if (dev == null) { sb.Append(picker); return Page("Open ports", sb.ToString(), false); }

            var rows = _store.PortsByDevice(dev);
            var open = rows.Where(r => r[6] == "1").ToList();
            var closed = rows.Where(r => r[6] != "1").ToList();
            sb.Append(DeviceHeaderHtml(dev));
            sb.Append("<p class='muted'>").Append(open.Count).Append(" open now · ").Append(closed.Count).Append(" seen earlier (now closed).</p>");

            sb.Append("<h4>Currently open</h4>");
            PortsTable(sb, open);
            if (closed.Count > 0)
            {
                sb.Append("<details class='acked'><summary>Previously seen · ").Append(closed.Count).Append("</summary>");
                PortsTable(sb, closed);
                sb.Append("</details>");
            }
            return Page("Open ports", sb.ToString(), false);
        }

        private static void PortsTable(StringBuilder sb, List<string[]> rows)
        {
            sb.Append("<table><tr><th>Port</th><th>Protocol</th><th>Service</th><th>Process</th><th>Times opened</th><th>First seen</th><th>Last seen</th></tr>");
            foreach (var r in rows) // port,proto,service,process,risky,opens,currently_open,first_seen,last_seen
            {
                sb.Append(r[4] == "1" ? "<tr class='risk-row'>" : "<tr>");
                sb.Append(Td(r[0])).Append(Td(r[1])).Append(Td(r[2])).Append(Td(r[3])).Append(Td(r[5])).Append(Td(Dt(r[7]))).Append(Td(Dt(r[8]))).Append("</tr>");
            }
            if (rows.Count == 0) sb.Append("<tr><td colspan='7' class='muted'>none</td></tr>");
            sb.Append("</table>");
        }

        // ---------------------------------------------------------------- Connections (device search, active/seen)

        private string ConnectionsPageDb(HttpListenerContext ctx)
        {
            var sb = new StringBuilder("<h2>Connections</h2>");
            sb.Append(SearchForm("/connections", "q", "device name, IP or ID…", ctx.Request.QueryString["q"]));
            string picker; string dev = ResolveDevice(ctx.Request.QueryString, "/connections", out picker);
            if (dev == null) { sb.Append(picker); return Page("Connections", sb.ToString(), false); }

            var rows = _store.ConnsByDevice(dev);
            var active = rows.Where(r => r[7] == "1").ToList();
            var seen = rows.Where(r => r[7] != "1").ToList();
            sb.Append(DeviceHeaderHtml(dev));
            sb.Append("<p class='muted'>").Append(active.Count).Append(" active now · ").Append(seen.Count).Append(" seen earlier.</p>");

            sb.Append("<h4>Active now</h4>");
            ConnsTable(sb, active);
            sb.Append("<h4 style='margin-top:18px'>Seen (not active now) · ").Append(seen.Count).Append("</h4>");
            ConnsTable(sb, seen);
            return Page("Connections", sb.ToString(), false);
        }

        private static void ConnsTable(StringBuilder sb, List<string[]> rows)
        {
            sb.Append("<table><tr><th>Remote host/site</th><th>Port</th><th>Service</th><th>Process</th><th>User</th><th>Times connected</th><th>First seen</th><th>Last seen</th></tr>");
            foreach (var r in rows) // site,host,remote_port,service,process,puser,sessions,active,first_seen,last_seen
            {
                string host = string.IsNullOrEmpty(r[1]) || r[1] == r[0] ? r[0] : r[0] + " (" + r[1] + ")";
                sb.Append("<tr>").Append(Td(host, true)).Append(Td(r[2])).Append(Td(r[3])).Append(Td(r[4])).Append(Td(r[5])).Append(Td(r[6])).Append(Td(Dt(r[8]))).Append(Td(Dt(r[9]))).Append("</tr>");
            }
            if (rows.Count == 0) sb.Append("<tr><td colspan='8' class='muted'>none</td></tr>");
            sb.Append("</table>");
        }

        // ---------------------------------------------------------------- Inventory (CSV + device search)

        private string InventoryPageDb(HttpListenerContext ctx)
        {
            var sb = new StringBuilder("<h2>Inventory (CMDB)</h2><p><a class='btn' href='/cmdb'>Download CMDB CSV files (zip)</a></p>");
            sb.Append(SearchForm("/inventory", "q", "device name, serial or ID…", ctx.Request.QueryString["q"]));
            string picker; string dev = ResolveDevice(ctx.Request.QueryString, "/inventory", out picker);
            // Default (no device chosen): this is the network-wide software-exploit warning page.
            if (dev == null) { sb.Append(CveSummaryHtml()); sb.Append(picker); return Page("Inventory", sb.ToString(), false); }

            var r = _store.InventoryByDevice(dev);
            if (r == null) { sb.Append("<p class='muted'>No inventory stored for ").Append(E(DeviceName(dev))).Append(".</p>"); return Page("Inventory", sb.ToString(), false); }

            // Match this device's software against KEV once, up front (used for the callout and the list below).
            List<WireSoftware> sw;
            try { sw = Json.Deserialize<List<WireSoftware>>(r[26]) ?? new List<WireSoftware>(); } catch { sw = new List<WireSoftware>(); }
            var swHits = new Dictionary<string, List<CveFeed.Finding>>();
            if (_cve != null && _cve.Enabled)
                foreach (var s in sw)
                {
                    var f = _cve.Match(s.N, s.V, s.P).Where(x => x.State == CveFeed.Status2.Upgrade || x.State == CveFeed.Status2.NoFix).ToList();
                    if (f.Count > 0) swHits[s.N + "\u0000" + s.V] = f;
                }
            // columns: 0 device,1 name,2 manufacturer,3 model,4 serial,5 chassis,6 cpu,7 cores,8 ram_mb,9 disks,10 gpu,
            // 11 os_caption,12 os_build,13 os_release,14 os_arch,15 hotfix_count,16 last_patch,17 bios,18 antivirus,
            // 19 secure_boot,20 tpm,21 mac,22 ip,23 logged_on,24 collected_at,25 collected_by,26 software_json
            sb.Append(DeviceHeaderHtml(dev));
            if (swHits.Count > 0)
                sb.Append("<div class='cvebox warn'><div class='bnr'>⚠ ").Append(swHits.Count)
                  .Append(swHits.Count == 1 ? " installed program needs upgrading" : " installed programs need upgrading")
                  .Append(" — actively-exploited vulnerability with a newer fixed version (see Installed software below)</div></div>");
            sb.Append("<div class='invgrid'>");
            InvBox(sb, "System",
                new[] { "Name", r[1] }, new[] { "Manufacturer", r[2] }, new[] { "Model", r[3] },
                new[] { "Chassis", r[5] }, new[] { "Serial", r[4] });
            InvBox(sb, "Processor",
                new[] { "CPU", r[6] }, new[] { "Cores", ToInt(r[7]) > 0 ? r[7] : "" });
            InvBox(sb, "Memory",
                new[] { "Installed RAM", ToInt(r[8]) > 0 ? (((ToInt(r[8]) + 512) / 1024) + " GB") : "" });
            InvBox(sb, "Operating system",
                new[] { "OS", r[11] }, new[] { "Version", r[13] }, new[] { "Architecture", r[14] }, new[] { "Build", r[12] });
            InvBox(sb, "Firmware & security",
                new[] { "BIOS", r[17] }, new[] { "Secure Boot", r[19] }, new[] { "TPM", r[20] }, new[] { "Antivirus", r[18] });
            InvBox(sb, "Graphics", new[] { "GPU", r[10] });

            var disks = new List<string[]>();
            foreach (var one in (r[9] ?? "").Split(new[] { ", " }, StringSplitOptions.RemoveEmptyEntries))
            {
                int sp = one.IndexOf(' ');
                disks.Add(sp > 0 ? new[] { one.Substring(0, sp), one.Substring(sp + 1) } : new[] { "Disk", one });
            }
            InvBox(sb, "Storage", disks.ToArray());

            // Network — one box per adapter (port), each with its MAC and its own IPv4/IPv6 addresses.
            // The live device keeps the structured NIC list; the DB columns are a positional fallback.
            List<WireNic> nics = null;
            Device ddev;
            if (_fleet.Devices.TryGetValue(dev, out ddev) && ddev.Inventory != null) nics = ddev.Inventory.Nics;
            if (nics != null && nics.Count > 0)
            {
                foreach (var n in nics)
                {
                    if (string.IsNullOrWhiteSpace(n.Mac) && string.IsNullOrWhiteSpace(n.Ips)) continue;
                    NetBox(sb, string.IsNullOrWhiteSpace(n.Desc) ? "Network adapter" : n.Desc, n.Mac, n.Ips);
                }
            }
            else
            {
                var macs = SplitSemi(r[21]); var grp = SplitSemi(r[22]);
                if (macs.Count <= 1 && grp.Count <= 1) NetBox(sb, "Network", r[21], r[22]);
                else for (int k = 0; k < Math.Max(macs.Count, grp.Count); k++)
                        NetBox(sb, "Network adapter " + (k + 1), k < macs.Count ? macs[k] : "", k < grp.Count ? grp[k] : "");
            }

            InvBox(sb, "Maintenance",
                new[] { "Latest hotfix", (Dt(r[16]) + (ToInt(r[15]) > 0 ? " (" + r[15] + " installed)" : "")).Trim() },
                new[] { "Logged on", r[23] });
            sb.Append("</div>");
            sb.Append("<p class='muted'>Collected ").Append(E(Dt(r[24]))).Append(string.IsNullOrEmpty(r[25]) ? "" : " by " + E(r[25])).Append("</p>");

            // installed software — items needing an upgrade shown first, each marked with the required action.
            {
                bool cveCol = swHits.Count > 0;
                sb.Append("<details class='acked'").Append(cveCol ? " open" : "").Append("><summary>Installed software · ").Append(sw.Count);
                if (cveCol) sb.Append(" · <span class='pill ransom'>").Append(swHits.Count).Append(" need upgrading</span>");
                sb.Append("</summary><table><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Installed</th>").Append(cveCol ? "<th>Action</th><th>CVE</th>" : "").Append("</tr>");
                foreach (var s in sw.OrderBy(x => swHits.ContainsKey(x.N + "\u0000" + x.V) ? 0 : 1).ThenBy(x => x.N, StringComparer.OrdinalIgnoreCase))
                {
                    List<CveFeed.Finding> h; bool flag = swHits.TryGetValue(s.N + "\u0000" + s.V, out h);
                    sb.Append(flag ? "<tr class='swflag'>" : "<tr>");
                    sb.Append("<td>").Append(E(s.N)).Append(flag ? " <span class='pill'>" + E(SwAction(h)) + "</span>" : "").Append("</td>");
                    sb.Append(Td(s.V)).Append(Td(s.P)).Append(Td(s.D));
                    if (cveCol)
                    {
                        sb.Append("<td>").Append(flag ? (h.Any(x => x.Ransomware) ? "<span class='pill ransom'>ransomware</span>" : E(SwAction(h))) : "").Append("</td>");
                        sb.Append("<td class='mono'>").Append(flag ? E(string.Join(", ", h.Select(x => x.Cve).Where(c => !string.IsNullOrEmpty(c)).Distinct().Take(4))) : "").Append("</td>");
                    }
                    sb.Append("</tr>");
                }
                sb.Append("</table></details>");
            }
            return Page("Inventory", sb.ToString(), false);
        }

        private static string SwAction(List<CveFeed.Finding> f)
        {
            if (f.Any(x => x.State == CveFeed.Status2.Upgrade))
            {
                var fix = f.Where(x => x.State == CveFeed.Status2.Upgrade && !string.IsNullOrEmpty(x.FixedVersion))
                           .Select(x => x.FixedVersion)
                           .OrderBy(v => v, Comparer<string>.Create(CveFeed.CompareVersions)).LastOrDefault();
                return fix != null ? "Upgrade to " + fix : "Upgrade required";
            }
            return "No fix — mitigate";
        }

        // The network-wide software-exploit warning: installed software with an actively-exploited vulnerability
        // (CISA KEV) whose installed version is actually below the fix (NVD). Patched software does not appear.
        private string CveSummaryHtml()
        {
            if (_cve == null || !_cve.Enabled)
                return "<div class='cvebox'><div class='bnr'>Software exploit warnings</div><div class='crow muted'>Turn on “Warn on exploited software” in Settings to check installed software against CISA KEV + NVD.</div></div>";
            if (_cve.Count == 0)
                return "<div class='cvebox'><div class='bnr'>Software exploit warnings</div><div class='crow muted'>Feed not loaded yet — " + E(_cve.Status) + ".</div></div>";

            var rows = new List<string[]>();   // 0 device-name,1 device-id,2 software,3 version,4 action,5 cves,6 ransomware
            int devices = 0, flagged = 0, pending = 0;
            foreach (var inv in _store.AllInventoryForCmdb())
            {
                devices++;
                List<WireSoftware> sw;
                try { sw = Json.Deserialize<List<WireSoftware>>(inv[26]) ?? new List<WireSoftware>(); } catch { continue; }
                bool any = false;
                foreach (var s in sw)
                {
                    var hits = _cve.Match(s.N, s.V, s.P);
                    var act = hits.Where(x => x.State == CveFeed.Status2.Upgrade || x.State == CveFeed.Status2.NoFix).ToList();
                    if (act.Count == 0) { if (hits.Any(x => x.State == CveFeed.Status2.Unknown)) pending++; continue; }
                    any = true;
                    bool ransom = act.Any(x => x.Ransomware);
                    string cves = string.Join(", ", act.Select(x => x.Cve).Where(c => !string.IsNullOrEmpty(c)).Distinct().Take(6));
                    rows.Add(new[] { inv[1], inv[0], s.N, s.V ?? "", SwAction(act), cves, ransom ? "1" : "0" });
                }
                if (any) flagged++;
            }

            string pend = pending > 0 ? " <span class='muted'>(" + pending + " more awaiting version data)</span>" : "";
            if (rows.Count == 0)
                return "<div class='cvebox ok'><div class='bnr'>Software exploit warnings</div><div class='crow'>✓ No software needing an urgent upgrade across " + devices + " device(s)." + pend + " <span class='muted'>" + E(_cve.Status) + "</span></div></div>";

            rows = rows.OrderByDescending(x => x[6]).ThenBy(x => x[0], StringComparer.OrdinalIgnoreCase).ToList();
            var sb = new StringBuilder();
            sb.Append("<div class='cvebox warn'><div class='bnr'>⚠ Software needing upgrade on the network — ").Append(flagged).Append(" of ").Append(devices).Append(" device(s)").Append(pend).Append("</div>");
            sb.Append("<table class='cvetbl'><tr><th>Device</th><th>Software</th><th>Installed</th><th>Action</th><th>Actively-exploited CVE</th><th>Risk</th></tr>");
            foreach (var f in rows)
            {
                sb.Append("<tr><td><a href='/inventory?q=").Append(Uri.EscapeDataString(f[1])).Append("'>").Append(E(f[0])).Append("</a></td>")
                  .Append(Td(f[2])).Append("<td class='mono'>").Append(E(f[3])).Append("</td>")
                  .Append("<td>").Append(E(f[4])).Append("</td>")
                  .Append("<td class='mono'>").Append(E(f[5])).Append("</td>")
                  .Append("<td>").Append(f[6] == "1" ? "<span class='pill ransom'>ransomware</span>" : "<span class='pill'>exploited</span>").Append("</td></tr>");
            }
            sb.Append("</table><div class='crow muted'>Only software whose installed version is below a fix for an actively-exploited vulnerability is listed (CISA KEV + NVD). ").Append(E(_cve.Status)).Append("</div></div>");
            return sb.ToString();
        }

        // One inventory section: a banner-titled box with label/value rows. Empty-value rows are skipped,
        // and the whole box is omitted if nothing in it has a value.
        private static void InvBox(StringBuilder sb, string title, params string[][] rows)
        {
            var present = rows.Where(x => x != null && x.Length == 2 && !string.IsNullOrWhiteSpace(x[1])).ToList();
            if (present.Count == 0) return;
            sb.Append("<div class='invbox'><div class='bnr'>").Append(E(title)).Append("</div>");
            foreach (var x in present)
                sb.Append("<div class='row'><span class='k'>").Append(E(x[0])).Append("</span><span class='v'>").Append(E(x[1])).Append("</span></div>");
            sb.Append("</div>");
        }

        // One network-adapter box: MAC first, then IPv4 addresses, then IPv6 addresses, each on its own row.
        private static void NetBox(StringBuilder sb, string title, string mac, string ips)
        {
            var rows = new List<string[]>();
            if (!string.IsNullOrWhiteSpace(mac)) rows.Add(new[] { "MAC", mac.Trim() });
            var list = SplitIps(ips);
            foreach (var ip in list.Where(x => !x.Contains(':'))) rows.Add(new[] { "IPv4", ip });
            foreach (var ip in list.Where(x => x.Contains(':'))) rows.Add(new[] { "IPv6", ip });
            if (rows.Count == 0) return;
            sb.Append("<div class='invbox'><div class='bnr'>").Append(E(title)).Append("</div>");
            foreach (var x in rows)
                sb.Append("<div class='row'><span class='k'>").Append(E(x[0])).Append("</span><span class='v mono'>").Append(E(x[1])).Append("</span></div>");
            sb.Append("</div>");
        }
        private static List<string> SplitIps(string s) =>
            (s ?? "").Split(new[] { ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
        private static List<string> SplitSemi(string s) =>
            (s ?? "").Split(';').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();

        private static void Kv(StringBuilder sb, string k, string v)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            sb.Append("<tr><td class='lbl'>").Append(E(k)).Append("</td><td>").Append(E(v)).Append("</td></tr>");
        }

        private static int ToInt(string s) { int v; return int.TryParse(s, out v) ? v : 0; }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>Builds a self-contained HTML report of every direct connection the collector knows about.</summary>
    internal static class ReportWriter
    {
        private static string H(string s) => WebUtility.HtmlEncode(s ?? "");
        private static string N(int n) => n.ToString(CultureInfo.InvariantCulture);

        public static string Build(Fleet fleet, Resolver res, SiteRater rater, Func<Conn, string> dns, Func<Conn, string> ptr, string collectorName, int port)
        {
            DateTime now = DateTime.Now;
            var owners = fleet.IpOwners();
            var devices = fleet.Devices.Values.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var links = fleet.Links();
            var all = fleet.AllConns().Where(c => c.HasRemote && !c.IsUdp && !c.IsListening).ToList();

            Func<Conn, string> hostName = c =>
            {
                if (c.DnsName.Length > 0) return c.DnsName;
                if (c.PtrName.Length > 0) return c.PtrName;
                var p = res.ReverseName(c.RemoteIp);
                return p.StartsWith("(") ? "" : p;
            };

            var lanOther = all.Where(c =>
            {
                string sc = Resolver.Scope(c.RemoteIp);
                return (sc == "LAN" || sc == "Link-local" || sc == "CGNAT") && !owners.ContainsKey(c.RemoteIp.ToString());
            }).ToList();
            var internet = all.Where(c => Resolver.Scope(c.RemoteIp) == "Internet" && !owners.ContainsKey(c.RemoteIp.ToString())).ToList();

            DateTime since = fleet.AllConns().Select(c => c.FirstSeen).DefaultIfEmpty(now).Min();
            if (devices.Count > 0) since = new[] { since, devices.Min(d => d.FirstSeen) }.Min();

            // exposed ports
            var exposed = new List<Tuple<Device, Conn>>();
            foreach (var d in devices)
                foreach (var c in d.Conns.Values.Where(x => x.Active && x.IsListening && !IPAddress.IsLoopback(x.LocalIp)))
                    exposed.Add(Tuple.Create(d, c));

            var sites = SiteGroups.Build(fleet, rater, owners, dns, ptr, true);
            int unsafeSites = sites.Count(x => x.Band == "unsafe"), questionable = sites.Count(x => x.Band == "questionable");

            var sb = new StringBuilder();
            sb.Append("<!DOCTYPE html><html lang=\"en-GB\"><head><meta charset=\"utf-8\"><title>Netlattice network report ")
              .Append(H(now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))).Append("</title><style>")
              .Append(@"
body{font-family:'Segoe UI',Arial,sans-serif;margin:32px auto;max-width:1300px;color:#1d2433;padding:0 20px;line-height:1.45}
h1{font-size:26px;margin:0 0 4px} h2{font-size:19px;margin:34px 0 6px;border-bottom:2px solid #e3e8f0;padding-bottom:4px}
h3{font-size:15px;margin:22px 0 6px;color:#2b3a55}
.meta{color:#5b6577;font-size:13px} .note{color:#5b6577;font-size:13px;margin:4px 0 10px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.card{border:1px solid #e3e8f0;border-radius:8px;padding:10px 16px;min-width:150px;background:#f8fafc}
.card b{display:block;font-size:24px} .card span{font-size:12px;color:#5b6577}
table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0 10px}
th{background:#eef2f8;text-align:left;padding:6px 8px;border-bottom:1px solid #d5dce8;white-space:nowrap}
td{padding:5px 8px;border-bottom:1px solid #eef1f6;vertical-align:top}
tr.risk td{background:#ffe9e9} tr.amber td{background:#fff6dc} tr.band td{background:#2b3a55;color:#fff;font-weight:600;padding:7px 8px}
.score{font-weight:700;white-space:nowrap} .sec{color:#a11;font-weight:600} tr.off td{color:#8a93a3} tr.closed td{color:#8a93a3}
.pill{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;background:#e6f4ea;color:#1e7b34}
.pill.off{background:#eee;color:#666} .pill.warn{background:#ffe1e1;color:#a11}
.arrow{color:#7a8597} .mono{font-family:Consolas,monospace;font-size:12px}
@media print{body{margin:0;max-width:none} h2{page-break-after:avoid} tr{page-break-inside:avoid}}
</style></head><body>");

            sb.Append("<h1>Netlattice network report</h1>");
            sb.Append("<div class=\"meta\">Generated ").Append(H(now.ToString("dddd d MMMM yyyy, HH:mm:ss", CultureInfo.InvariantCulture)))
              .Append(" by Netlattice Collector on <b>").Append(H(collectorName)).Append("</b> (listening on port ").Append(N(port)).Append(")")
              .Append(" · covers everything seen since ").Append(H(Ui.TD(since))).Append("</div>");

            int online = devices.Count(d => d.Online);
            int linkOpen = links.Count(l => l.Active);
            int risky = exposed.Count(t => Ui.RiskyPorts.Contains(t.Item2.LocalPort));
            sb.Append("<div class=\"cards\">");
            Card(sb, N(devices.Count), "devices reporting (" + online + " online)");
            Card(sb, N(links.GroupBy(l => l.Client.Id + ">" + l.Server.Id + ":" + l.ServerPort).Count()), "direct device-to-device services (" + linkOpen + " connections open)");
            Card(sb, N(lanOther.Select(c => c.RemoteIp.ToString()).Distinct().Count()), "other local-network devices contacted");
            Card(sb, N(internet.Select(c => c.RemoteIp.ToString()).Distinct().Count()), "internet hosts contacted");
            Card(sb, N(unsafeSites), "device/website pairs rated not work-safe (8–10)" + (questionable > 0 ? ", " + questionable + " questionable" : ""));
            Card(sb, N(exposed.Count), "open ports reachable from the network" + (risky > 0 ? " (" + risky + " worth checking)" : ""));
            sb.Append("</div>");

            // 1. devices
            sb.Append("<h2>1. Devices running Netlattice</h2>");
            sb.Append("<table><tr><th>Device</th><th>Status</th><th>Logged-in user(s)</th><th>IP addresses</th><th>Agent runs as</th><th>Version</th><th>First report</th><th>Last report</th><th>Open connections</th><th>Talks directly to</th></tr>");
            foreach (var d in devices)
            {
                var peers = links.Where(l => l.Client == d || l.Server == d).Select(l => l.Client == d ? l.Server.Name : l.Client.Name).Distinct().OrderBy(x => x);
                sb.Append(d.Online ? "<tr>" : "<tr class=\"off\">");
                sb.Append("<td><b>").Append(H(d.Name)).Append("</b>").Append(d.IsSelf ? " <span class=\"meta\">(this server)</span>" : "").Append("</td>");
                sb.Append("<td><span class=\"pill").Append(d.Online ? "" : " off").Append("\">").Append(d.Online ? "Online" : "Offline").Append("</span></td>");
                sb.Append("<td>").Append(H(d.LoggedOnText)).Append("</td>");
                sb.Append("<td class=\"mono\">").Append(H(string.Join(", ", d.Ips.OrderBy(x => x.Contains(":") ? 1 : 0).ThenBy(x => x)))).Append("</td>");
                sb.Append("<td>").Append(H(d.User)).Append("</td><td>").Append(H(d.App)).Append("</td>");
                sb.Append("<td>").Append(H(Ui.TD(d.FirstSeen))).Append("</td><td>").Append(H(Ui.TD(d.LastReport))).Append("</td>");
                sb.Append("<td>").Append(N(d.Conns.Values.Count(c => c.Active && c.HasRemote && !c.IsListening))).Append("</td>");
                sb.Append("<td>").Append(H(string.Join(", ", peers))).Append("</td></tr>");
            }
            sb.Append("</table>");

            // 2. website ratings
            sb.Append("<h2>2. Website ratings, most unwanted first</h2>");
            sb.Append("<p class=\"note\">Each row is a website one device connected to. Classification comes from the first source that knew the site (your overrides, UT1 lists, Cloudflare Radar, VirusTotal, Cloudflare intelligence, the family filter, or a name-based guess); the rating (1 = fine at work, 10 = definitely not) comes from the collector's rating table. ")
              .Append("<b>Device user</b> is the Windows account that owned the program (or browser profile); <b>Logged-in user</b> is who was signed in to that PC. ")
              .Append("<b>Evidence</b> says whether the site was seen as a network connection, in browser history (PCs that share it), or both.</p>");
            if (rater.Token.Length == 0 && rater.VtKey.Length == 0)
                sb.Append("<p class=\"note\"><i>Only the free local lists (UT1) are in use; add Cloudflare / VirusTotal keys in the collector's Configuration to classify more sites.</i></p>");
            if (sites.Count == 0) sb.Append("<p class=\"note\"><i>No internet connections seen yet.</i></p>");
            else
            {
                sb.Append("<table><tr><th>Rating</th><th>Website</th><th>Classification</th><th>Device</th><th>Device user</th><th>Logged-in user</th><th>Evidence</th><th>Programs / browsers</th><th>Host names</th><th>Pages</th><th>Connections</th><th>Last seen</th></tr>");
                foreach (var band in SiteGroups.BandOrder)
                {
                    var rows = sites.Where(x => x.Band == band).ToList();
                    if (rows.Count == 0) continue;
                    sb.Append("<tr class=\"band\"><td colspan=\"12\">").Append(H(SiteGroups.BandTitle[band])).Append(" · ").Append(N(rows.Count)).Append("</td></tr>");
                    foreach (var r in rows)
                    {
                        string cls = r.Score.Security.Length > 0 || r.Score.Score >= 8 ? "risk" : r.Score.Score >= 5 ? "amber" : "";
                        sb.Append("<tr").Append(cls.Length > 0 ? " class=\"" + cls + "\"" : "").Append(">");
                        sb.Append("<td class=\"score\">").Append(H(r.RatingText)).Append("</td>");
                        sb.Append("<td><b>").Append(H(r.Website)).Append("</b></td>");
                        sb.Append("<td>").Append(H(r.Score.Classification));
                        if (r.Score.Security.Length > 0) sb.Append("<br><span class=\"sec\">Security risk: ").Append(H(r.Score.Security)).Append("</span>");
                        sb.Append("</td>");
                        sb.Append("<td>").Append(H(r.Device.Name)).Append("</td>");
                        sb.Append("<td>").Append(H(r.ProcUsers)).Append("</td>");
                        sb.Append("<td>").Append(H(r.LoggedOn)).Append("</td>");
                        sb.Append("<td>").Append(H(r.Evidence)).Append("</td>");
                        sb.Append("<td>").Append(H(r.Programs)).Append("</td>");
                        sb.Append("<td class=\"mono\">").Append(H(r.Hosts)).Append("</td>");
                        sb.Append("<td>").Append(r.Pages > 0 ? N(r.Pages) : "").Append("</td>");
                        sb.Append("<td>").Append(r.Seen > 0 ? N(r.Seen) : "").Append("</td>");
                        sb.Append("<td>").Append(H(Ui.TD(r.Last))).Append("</td></tr>");
                    }
                }
                sb.Append("</table>");
            }

            // 3. device-to-device
            sb.Append("<h2>3. Direct connections between Netlattice devices</h2>");
            sb.Append("<p class=\"note\">Each row is a service on one device used by another. The client opened the connection; the server was listening on the port shown. ")
              .Append("\"Both\" means both PCs reported the connection, so it is confirmed from each end.</p>");
            if (links.Count == 0) sb.Append("<p class=\"note\"><i>No direct connections between Netlattice devices have been seen yet.</i></p>");
            else
            {
                sb.Append("<table><tr><th>Client device</th><th>Client program</th><th></th><th>Server device</th><th>Port</th><th>Server program</th><th>Open now</th><th>Connections seen</th><th>First seen</th><th>Last seen</th><th>Reported by</th></tr>");
                foreach (var g in links.GroupBy(l => l.Client.Id + ">" + l.Server.Id + ":" + l.ServerPort)
                                       .OrderBy(g => g.First().Client.Name).ThenBy(g => g.First().Server.Name).ThenBy(g => g.First().ServerPort))
                {
                    var f = g.First();
                    int open = g.Count(l => l.Active);
                    bool both = g.Any(l => l.BothSides);
                    bool risk = Ui.RiskyPorts.Contains(f.ServerPort);
                    sb.Append(open > 0 ? (risk ? "<tr class=\"risk\">" : "<tr>") : "<tr class=\"closed\">");
                    sb.Append("<td><b>").Append(H(f.Client.Name)).Append("</b><br><span class=\"mono\">").Append(H(string.Join(", ", g.Select(l => l.ClientIp).Distinct()))).Append("</span></td>");
                    sb.Append("<td>").Append(H(Join(g.Select(l => l.ClientProc)))).Append("</td><td class=\"arrow\">&rarr;</td>");
                    sb.Append("<td><b>").Append(H(f.Server.Name)).Append("</b><br><span class=\"mono\">").Append(H(string.Join(", ", g.Select(l => l.ServerIp).Distinct()))).Append("</span></td>");
                    sb.Append("<td>").Append(H(Ui.PortList(new[] { f.ServerPort }))).Append("</td>");
                    sb.Append("<td>").Append(H(Join(g.Select(l => l.ServerProc)))).Append("</td>");
                    sb.Append("<td>").Append(N(open)).Append("</td><td>").Append(N(g.Count())).Append("</td>");
                    sb.Append("<td>").Append(H(Ui.TD(g.Min(l => l.First)))).Append("</td><td>").Append(H(Ui.TD(g.Max(l => l.Last)))).Append("</td>");
                    sb.Append("<td>").Append(both ? "Both" : (g.Any(l => !string.IsNullOrEmpty(l.ClientProc)) ? "Client only" : "Server only")).Append("</td></tr>");
                }
                sb.Append("</table>");
            }

            // 3. other LAN devices
            sb.Append("<h2>4. Connections to other local-network devices</h2>");
            sb.Append("<p class=\"note\">Devices on your network that are not running Netlattice, for example routers, printers, NAS boxes, TVs and phones.</p>");
            if (lanOther.Count == 0) sb.Append("<p class=\"note\"><i>None seen.</i></p>");
            else
            {
                sb.Append("<table><tr><th>From device</th><th>To IP</th><th>Host name</th><th>Ports</th><th>Programs</th><th>Open now</th><th>Seen</th><th>First seen</th><th>Last seen</th></tr>");
                foreach (var g in lanOther.GroupBy(c => c.DeviceId + "|" + c.RemoteIp).OrderBy(g => DevName(fleet, g.First().DeviceId)).ThenBy(g => g.First().RemoteIp.ToString()))
                    ConnGroupRow(sb, fleet, g.ToList(), hostName);
                sb.Append("</table>");
            }

            // 4. internet
            sb.Append("<h2>5. Internet connections by device</h2>");
            if (internet.Count == 0) sb.Append("<p class=\"note\"><i>None seen.</i></p>");
            foreach (var dg in internet.GroupBy(c => c.DeviceId).OrderBy(g => DevName(fleet, g.Key)))
            {
                int hosts = dg.Select(c => c.RemoteIp.ToString()).Distinct().Count();
                sb.Append("<h3>").Append(H(DevName(fleet, dg.Key))).Append(" <span class=\"meta\">· ").Append(N(hosts)).Append(" hosts</span></h3>");
                sb.Append("<table><tr><th>From device</th><th>Remote IP</th><th>Host name</th><th>Ports</th><th>Programs</th><th>Open now</th><th>Seen</th><th>First seen</th><th>Last seen</th></tr>");
                foreach (var g in dg.GroupBy(c => c.RemoteIp.ToString()).OrderByDescending(g => g.Count(c => c.Active)).ThenByDescending(g => g.Count()))
                    ConnGroupRow(sb, fleet, g.ToList(), hostName);
                sb.Append("</table>");
            }

            // 5. exposed ports
            sb.Append("<h2>6. Open ports reachable from the network</h2>");
            sb.Append("<p class=\"note\">Ports each device is listening on that other machines could connect to (ports bound only to the PC itself are left out). Red rows are services that are commonly attacked or unencrypted. Whether they can be reached from the internet depends on your router and Windows Firewall.</p>");
            if (exposed.Count == 0) sb.Append("<p class=\"note\"><i>None.</i></p>");
            else
            {
                sb.Append("<table><tr><th>Device</th><th>Port</th><th>Process</th><th>Reachable from</th><th>Connected from</th><th>Note</th></tr>");
                foreach (var t in exposed.OrderBy(x => x.Item1.Name).ThenBy(x => x.Item2.LocalPort))
                {
                    var d = t.Item1; var c = t.Item2;
                    var from = d.Conns.Values.Where(x => !x.IsListening && x.HasRemote && x.LocalPort == c.LocalPort && x.Pid == c.Pid)
                        .Select(x => { Device od; return owners.TryGetValue(x.RemoteIp.ToString(), out od) ? od.Name : x.RemoteIp.ToString(); })
                        .Distinct().OrderBy(x => x).ToList();
                    bool risk = Ui.RiskyPorts.Contains(c.LocalPort);
                    sb.Append(risk ? "<tr class=\"risk\">" : "<tr>");
                    sb.Append("<td>").Append(H(d.Name)).Append("</td><td>").Append(H(c.Proto + " " + Ui.PortList(new[] { c.LocalPort }))).Append("</td>");
                    sb.Append("<td>").Append(H(c.ProcName)).Append("</td><td>").Append(H(Ui.Reach(c.LocalIp))).Append("</td>");
                    sb.Append("<td>").Append(from.Count == 0 ? "<span class=\"meta\">nothing seen</span>" : H(string.Join(", ", from))).Append("</td>");
                    sb.Append("<td>").Append(H(Ui.PortNote(c.LocalPort, false))).Append("</td></tr>");
                }
                sb.Append("</table>");
            }

            sb.Append("<h2>Notes</h2><ul class=\"note\">")
              .Append("<li>Only devices running Netlattice and reporting to this collector are fully visible. Other devices appear only when a Netlattice device talks to them.</li>")
              .Append("<li>Connections are sampled every few seconds, so very short connections can be missed.</li>")
              .Append("<li>Host names come from each PC's own DNS lookups (the name the program asked for), or from reverse DNS when that isn't available.</li>")
              .Append("<li>Greyed rows are connections that have since closed.</li>")
              .Append("<li>Website categories come from UT1 blocklists (CC BY-SA, Université Toulouse Capitole), Cloudflare Radar (CC BY-NC 4.0), VirusTotal and Cloudflare. Ratings are only as good as the categories, and name-based guesses are marked as such, so treat them as a guide.</li></ul>");
            sb.Append("<p class=\"meta\" style=\"margin-top:28px\">Netlattice ").Append(H(Brand.Version)).Append(" by Caffeine Coders</p>");
            sb.Append("</body></html>");
            return sb.ToString();
        }

        private static void Card(StringBuilder sb, string big, string label)
        {
            sb.Append("<div class=\"card\"><b>").Append(H(big)).Append("</b><span>").Append(H(label)).Append("</span></div>");
        }

        private static string Join(IEnumerable<string> items) =>
            string.Join(", ", items.Where(s => !string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s));

        private static string DevName(Fleet f, string id)
        {
            Device d;
            return id != null && f.Devices.TryGetValue(id, out d) ? d.Name : "?";
        }

        private static void ConnGroupRow(StringBuilder sb, Fleet fleet, List<Conn> g, Func<Conn, string> hostName)
        {
            var c0 = g[0];
            int open = g.Count(c => c.Active);
            string name = g.Select(hostName).FirstOrDefault(s => s.Length > 0) ?? "";
            sb.Append(open > 0 ? "<tr>" : "<tr class=\"closed\">");
            sb.Append("<td>").Append(H(DevName(fleet, c0.DeviceId))).Append("</td>");
            sb.Append("<td class=\"mono\">").Append(H(c0.RemoteIp.ToString())).Append("</td>");
            sb.Append("<td>").Append(H(name)).Append("</td>");
            sb.Append("<td>").Append(H(Ui.PortList(g.Select(c => c.RemotePort)))).Append("</td>");
            sb.Append("<td>").Append(H(Join(g.Select(c => c.ProcName)))).Append("</td>");
            sb.Append("<td>").Append(N(open)).Append("</td><td>").Append(N(g.Count)).Append("</td>");
            sb.Append("<td>").Append(H(Ui.TD(g.Min(c => c.FirstSeen)))).Append("</td><td>").Append(H(Ui.TD(g.Max(c => c.LastSeen)))).Append("</td></tr>");
        }
    }
}

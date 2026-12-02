using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// Renders the network map as an SVG for the browser: Netlattice devices on an inner ring, other LAN
    /// devices on a middle ring and internet hosts on the outer ring, with cyan links between devices that
    /// talk directly to each other. Mirrors the desktop map's idea without needing GDI+.
    /// </summary>
    /// <summary>What to include when rendering the map. Lets the browser hide links/hosts it doesn't need.</summary>
    internal sealed class MapFilter
    {
        public bool DevLinks = true;   // device-to-device links (cyan)
        public bool Lan = true;        // other LAN hosts and the lines to them
        public bool Net = true;        // internet hosts and the lines to them
        public HashSet<string> Exclude;  // device ids to hide; null/empty = show all
        public static readonly MapFilter All = new MapFilter();
        public bool Dev(string id) { return Exclude == null || !Exclude.Contains(id); }
    }

    internal static class SvgMap
    {
        private const int W = 1200, H = 820;
        private const string Bg = "#0e1420", Txt = "#d7deeb", Dim = "#78849a";

        private static string Scope(string s)
        {
            switch (s)
            {
                case "Internet": return "#ff9f43";
                case "LAN": return "#2ecc71";
                case "Link-local": return "#1abc9c";
                default: return "#c8c8c8";
            }
        }

        public static string Render(Fleet fleet, Resolver res) { return Render(fleet, res, MapFilter.All); }

        public static string Render(Fleet fleet, Resolver res, MapFilter f, HostProbe probe = null, int idleSeconds = 0)
        {
            f = f ?? MapFilter.All;
            var owners = fleet.IpOwners();
            var devices = fleet.Devices.Values.Where(d => f.Dev(d.Id)).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var shown = new HashSet<string>(devices.Select(d => d.Id));
            var links = fleet.Links().Where(l => shown.Contains(l.Client.Id) && shown.Contains(l.Server.Id)).ToList();

            double cx = W / 2.0, cy = H / 2.0 + 10;
            double rDev = Math.Min(W, H) * 0.20, rLan = Math.Min(W, H) * 0.32, rNet = Math.Min(W, H) * 0.44;

            // positions
            var pos = new Dictionary<string, double[]>();
            Place(devices.Select(d => "d:" + d.Id).ToList(), cx, cy, rDev, pos, -Math.PI / 2);

            // other hosts (not Netlattice devices), only for the devices being shown
            // A closed/idle connection stays on the map for idleSeconds after it was last active, then drops off (0 = no cutoff).
            var hostConns = fleet.AllConns().Where(c => c.HasRemote && !c.IsListening && !c.IsUdp && shown.Contains(c.DeviceId) && !owners.ContainsKey(c.RemoteIp.ToString())
                && (c.Active || idleSeconds <= 0 || (DateTime.Now - c.LastSeen).TotalSeconds <= idleSeconds)).ToList();
            var lanHosts = !f.Lan ? new List<string>() : hostConns.Where(c => Resolver.Scope(c.RemoteIp) != "Internet").Select(c => c.RemoteIp.ToString()).Distinct().Take(40).ToList();
            var netHosts = !f.Net ? new List<string>() : hostConns.Where(c => Resolver.Scope(c.RemoteIp) == "Internet")
                .GroupBy(c => c.RemoteIp.ToString()).OrderByDescending(g => g.Count()).Select(g => g.Key).Take(60).ToList();
            Place(lanHosts.Select(h => "l:" + h).ToList(), cx, cy, rLan, pos, 0);
            Place(netHosts.Select(h => "n:" + h).ToList(), cx, cy, rNet, pos, 0.2);

            var sb = new StringBuilder();
            sb.Append("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 ").Append(W).Append(' ').Append(H)
              .Append("' font-family='Segoe UI,Arial,sans-serif'>");
            sb.Append("<rect width='").Append(W).Append("' height='").Append(H).Append("' fill='").Append(Bg).Append("'/>");
            // guide rings
            foreach (var r in new[] { rDev, rLan, rNet })
                sb.Append("<circle cx='").Append(F(cx)).Append("' cy='").Append(F(cy)).Append("' r='").Append(F(r))
                  .Append("' fill='none' stroke='#ffffff' stroke-opacity='0.08' stroke-dasharray='3 5'/>");

            // edges: device -> host
            foreach (var c in hostConns.GroupBy(c => c.DeviceId + "|" + c.RemoteIp))
            {
                var first = c.First();
                string a = "d:" + first.DeviceId;
                string ip = first.RemoteIp.ToString();
                string b = owners.ContainsKey(ip) ? null : (Resolver.Scope(first.RemoteIp) == "Internet" ? "n:" + ip : "l:" + ip);
                if (b == null || !pos.ContainsKey(a) || !pos.ContainsKey(b)) continue;
                bool live = c.Any(x => x.Active);
                Line(sb, pos[a], pos[b], Scope(Resolver.Scope(first.RemoteIp)), live ? 0.5 : 0.18, live ? 1.4 : 1.0, !live);
            }
            // device <-> device links (cyan, thicker)
            if (f.DevLinks)
                foreach (var g in links.GroupBy(l => string.CompareOrdinal(l.Client.Id, l.Server.Id) < 0 ? l.Client.Id + "|" + l.Server.Id : l.Server.Id + "|" + l.Client.Id))
                {
                    var fl = g.First();
                    string a = "d:" + fl.Client.Id, b = "d:" + fl.Server.Id;
                    if (pos.ContainsKey(a) && pos.ContainsKey(b)) Line(sb, pos[a], pos[b], "#40e0ff", 0.85, 2.4, !g.Any(l => l.Active));
                }

            // host nodes (LAN hosts get the active-probe tooltip; internet hosts are not probed)
            foreach (var h in lanHosts) HostNode(sb, pos["l:" + h], h, NameFor(fleet, h, res), Scope("LAN"), probe);
            foreach (var h in netHosts) HostNode(sb, pos["n:" + h], h, NameFor(fleet, h, res), Scope("Internet"), null);

            // device boxes
            foreach (var d in devices)
            {
                var p = pos["d:" + d.Id];
                string col = d.Online ? "#78c8ff" : "#888888";
                string sub = d.MainIp;
                DeviceBox(sb, p, d.Name, sub, col, d.Online, d.Inventory != null);
            }

            // legend + title
            sb.Append("<text x='18' y='28' fill='").Append(Txt).Append("' font-size='18' font-weight='600'>")
              .Append(Esc(devices.Count + " devices (" + devices.Count(d => d.Online) + " online) · " + links.Select(l => l.Client.Id + l.Server.Id).Distinct().Count() + " links · " + netHosts.Count + " internet hosts"))
              .Append("</text>");
            string[] leg = { "Netlattice device:#78c8ff", "Device link:#40e0ff", "LAN host:" + Scope("LAN"), "Internet host:" + Scope("Internet") };
            double lx = 18;
            foreach (var l in leg)
            {
                var parts = l.Split(':');
                sb.Append("<circle cx='").Append(F(lx + 6)).Append("' cy='").Append(H - 20).Append("' r='6' fill='").Append(parts[1]).Append("'/>");
                sb.Append("<text x='").Append(F(lx + 18)).Append("' y='").Append(H - 15).Append("' fill='").Append(Txt).Append("' font-size='13'>").Append(Esc(parts[0])).Append("</text>");
                lx += 34 + parts[0].Length * 7.5;
            }
            sb.Append("</svg>");
            return sb.ToString();
        }

        private static string NameFor(Fleet fleet, string ip, Resolver res)
        {
            var c = fleet.AllConns().FirstOrDefault(x => x.HasRemote && x.RemoteIp.ToString() == ip && (!string.IsNullOrEmpty(x.DnsName) || !string.IsNullOrEmpty(x.PtrName)));
            string dns = c != null ? c.DnsName : "";
            string ptr = c != null ? c.PtrName : "";
            if (string.IsNullOrEmpty(dns) && string.IsNullOrEmpty(ptr)) { IPAddress a; if (IPAddress.TryParse(ip, out a)) ptr = res.ReverseName(a); }
            return Ui.HostLabel(ip, dns, ptr);
        }

        private static void Place(List<string> ids, double cx, double cy, double r, Dictionary<string, double[]> pos, double offset)
        {
            int n = ids.Count;
            for (int i = 0; i < n; i++)
            {
                double a = offset + 2 * Math.PI * i / Math.Max(1, n);
                pos[ids[i]] = new[] { cx + Math.Cos(a) * r, cy + Math.Sin(a) * r };
            }
        }

        private static void Line(StringBuilder sb, double[] a, double[] b, string col, double op, double w, bool dash)
        {
            sb.Append("<line x1='").Append(F(a[0])).Append("' y1='").Append(F(a[1])).Append("' x2='").Append(F(b[0])).Append("' y2='").Append(F(b[1]))
              .Append("' stroke='").Append(col).Append("' stroke-opacity='").Append(F(op)).Append("' stroke-width='").Append(F(w)).Append('\'');
            if (dash) sb.Append(" stroke-dasharray='4 4'");
            sb.Append("/>");
        }

        private static void HostNode(StringBuilder sb, double[] p, string ip, string name, string col, HostProbe probe = null)
        {
            string title = probe != null ? probe.Tooltip(ip, name) : (ip + (name != ip ? " (" + name + ")" : ""));
            sb.Append("<circle cx='").Append(F(p[0])).Append("' cy='").Append(F(p[1])).Append("' r='6' fill='").Append(col).Append("'><title>").Append(Esc(title)).Append("</title></circle>");
            double tx = p[0] >= W / 2.0 ? p[0] + 9 : p[0] - 9;
            string anchor = p[0] >= W / 2.0 ? "start" : "end";
            sb.Append("<text x='").Append(F(tx)).Append("' y='").Append(F(p[1] + 4)).Append("' fill='").Append(Dim).Append("' font-size='11' text-anchor='").Append(anchor).Append("'>").Append(Esc(Trunc(name, 26))).Append("</text>");
        }

        private static void DeviceBox(StringBuilder sb, double[] p, string name, string sub, string col, bool online, bool hasInv)
        {
            double w = Math.Max(90, name.Length * 8.5 + 20), h = 42;
            double x = p[0] - w / 2, y = p[1] - h / 2;
            sb.Append("<g><rect x='").Append(F(x)).Append("' y='").Append(F(y)).Append("' rx='7' width='").Append(F(w)).Append("' height='").Append(h)
              .Append("' fill='").Append(online ? "#14263c" : "#242424").Append("' stroke='").Append(col).Append("' stroke-width='2'/>");
            sb.Append("<text x='").Append(F(p[0])).Append("' y='").Append(F(y + 18)).Append("' fill='#ffffff' font-size='14' font-weight='600' text-anchor='middle'>").Append(Esc(name)).Append("</text>");
            sb.Append("<text x='").Append(F(p[0])).Append("' y='").Append(F(y + 34)).Append("' fill='#c8d7eb' font-size='11' text-anchor='middle'>").Append(Esc(sub)).Append("</text>");
            sb.Append("</g>");
        }

        private static string F(double d) { return d.ToString("0.#", CultureInfo.InvariantCulture); }
        private static string Trunc(string s, int n) { s = s ?? ""; return s.Length <= n ? s : s.Substring(0, n - 1) + "…"; }
        private static string Esc(string s)
        {
            return (s ?? "").Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("'", "&#39;");
        }
    }
}

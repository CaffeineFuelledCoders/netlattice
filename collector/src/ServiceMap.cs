using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// The "Service map": a visual dependency explorer centred on one server, drawn as a left-to-right tree.
    /// The focal server sits at the top-left; its dependencies fan out to the right, one column per hop, with
    /// siblings stacked vertically, so the diagram stays readable with no crossing lines. A row of callers sits
    /// above the focal. Every edge is an arrow labelled with the server's port + service. Internet peers are
    /// summarised, unmonitored internal hosts are leaves, and loopback/self links are dropped. Monitored servers
    /// are clickable to re-centre. Built from the live fleet (fleet.Links() + connections) — no database needed.
    /// </summary>
    internal static class ServiceMap
    {
        private const int MaxDepth = 8, MaxLeafPerNode = 12;
        private const int NodeW = 165, NodeH = 42, ColW = 320, RowH = 62, Margin = 26, CallerBand = 86, ColMax = 640, Stub = 24;
        private const string Bg = "#0b0f17", Txt = "#e6edf6", Dim = "#8aa0bd", Line = "#33465f";
        private const string Focal = "#2f6df6", Dev = "#1f3350", Host = "#394b66", Net = "#5a4a2a", Expose = "#7a2d2d";

        private sealed class TNode
        {
            public string Label, Sub, Href, Kind, Port;   // Port = label on the edge from the parent
            public List<TNode> Kids = new List<TNode>();
            public double X, Y;
            public int Depth;
        }

        public static string Render(Fleet fleet, Resolver res, string focalId, Func<Conn, string> dns, Func<Conn, string> ptr)
        {
            Device focal;
            if (focalId == null || !fleet.Devices.TryGetValue(focalId, out focal))
                return Empty("Select a server to map its service dependencies.");

            var links = fleet.Links();
            var owners = fleet.IpOwners();

            // ---- downstream tree ----
            var root = new TNode { Label = focal.Name, Sub = focal.MainIp, Kind = "focal" };
            root.Kids = BuildKids(focal, 1, links, owners, dns, ptr, new HashSet<string> { focal.Id });

            // ---- callers (one hop, above the focal) ----
            var callers = BuildCallers(focal, links, owners, dns, ptr);

            // ---- layout: top-aligned horizontal tree ----
            // Column width grows to fit the widest port label, so the horizontal arrow into
            // every host is long enough to carry its port chip on the line.
            int colW = ColWFor(root);
            double nextY = Margin + CallerBand;
            Assign(root, 0, ref nextY, colW);
            int maxDepth = MaxDepthOf(root, 0);
            int W = Margin * 2 + maxDepth * colW + NodeW;
            int H = (int)Math.Max(nextY + Margin, Margin + CallerBand + RowH);
            // place callers in a row above the focal
            double cx = root.X;
            for (int i = 0; i < callers.Count; i++) { callers[i].X = cx + i * (NodeW + 24); callers[i].Y = Margin + 6; }
            if (callers.Count > 0) W = Math.Max(W, (int)(cx + callers.Count * (NodeW + 24)) + Margin);

            return Draw(root, callers, W, H);
        }

        // ---------- build ----------
        private static List<TNode> BuildKids(Device dev, int depth, List<DeviceLink> links, Dictionary<string, Device> owners,
                                             Func<Conn, string> dns, Func<Conn, string> ptr, HashSet<string> expanded)
        {
            var kids = new List<TNode>();
            if (depth > MaxDepth) return kids;

            foreach (var g in links.Where(l => l.Client.Id == dev.Id && l.Server.Id != dev.Id).GroupBy(l => l.Server.Id)
                                    .OrderBy(g => g.First().Server.Name))
            {
                var server = g.First().Server;
                string ports = PortsLabel(g.Select(l => l.ServerPort));
                var k = new TNode { Label = server.Name, Sub = server.MainIp, Href = "/service?dev=" + Uri.EscapeDataString(server.Id), Kind = "device", Port = ports };
                if (expanded.Add(server.Id)) k.Kids = BuildKids(server, depth + 1, links, owners, dns, ptr, expanded);
                else k.Kind = "ref";   // already shown in another branch — leaf, still clickable
                kids.Add(k);
            }

            var internal_ = new Dictionary<string, SortedSet<int>>();
            var internet = new HashSet<string>();
            foreach (var c in dev.Conns.Values.Where(c => c.HasRemote && !c.IsListening && !c.IsUdp && !IPAddress.IsLoopback(c.RemoteIp)))
            {
                string ip = c.RemoteIp.ToString();
                if (owners.ContainsKey(ip)) continue;                 // monitored (handled above) or self
                if (Resolver.Scope(c.RemoteIp) == "Internet") internet.Add(ip);
                else { if (!internal_.ContainsKey(ip)) internal_[ip] = new SortedSet<int>(); internal_[ip].Add(c.RemotePort); }
            }
            int shown = 0;
            foreach (var kv in internal_.OrderBy(k => k.Key))
            {
                if (shown++ >= MaxLeafPerNode) break;
                string name = HostName(dev, kv.Key, dns, ptr);
                kids.Add(new TNode { Label = name, Sub = name == kv.Key ? null : kv.Key, Kind = "host", Port = PortsLabel(kv.Value) });
            }
            if (internal_.Count > shown)
                kids.Add(new TNode { Label = "+" + (internal_.Count - shown) + " more internal", Kind = "more" });
            if (internet.Count > 0)
                kids.Add(new TNode { Label = "Internet", Sub = internet.Count + " host" + (internet.Count == 1 ? "" : "s"), Kind = "net" });
            return kids;
        }

        private static List<TNode> BuildCallers(Device focal, List<DeviceLink> links, Dictionary<string, Device> owners, Func<Conn, string> dns, Func<Conn, string> ptr)
        {
            var list = new List<TNode>();
            foreach (var g in links.Where(l => l.Server.Id == focal.Id && l.Client.Id != focal.Id).GroupBy(l => l.Client.Id).OrderBy(g => g.First().Client.Name))
            {
                var cl = g.First().Client;
                list.Add(new TNode { Label = cl.Name, Sub = cl.MainIp, Href = "/service?dev=" + Uri.EscapeDataString(cl.Id), Kind = "device", Port = PortsLabel(g.Select(l => l.ServerPort)) });
            }
            var inHosts = new Dictionary<string, SortedSet<int>>();
            var exposed = new SortedSet<int>();
            foreach (var c in focal.Conns.Values.Where(c => c.HasRemote && !c.IsUdp && c.Active && !IPAddress.IsLoopback(c.RemoteIp)))
            {
                if (!focal.ListensOn(c.LocalPort, false)) continue;
                string rip = c.RemoteIp.ToString();
                if (owners.ContainsKey(rip)) continue;
                if (Resolver.Scope(c.RemoteIp) == "Internet") exposed.Add(c.LocalPort);
                else { if (!inHosts.ContainsKey(rip)) inHosts[rip] = new SortedSet<int>(); inHosts[rip].Add(c.LocalPort); }
            }
            foreach (var kv in inHosts.OrderBy(k => k.Key))
                list.Add(new TNode { Label = HostName(focal, kv.Key, dns, ptr), Sub = kv.Key, Kind = "host", Port = PortsLabel(kv.Value) });
            if (exposed.Count > 0)
                list.Add(new TNode { Label = "Internet Exposed", Sub = PortsLabel(exposed), Kind = "exposed", Port = PortsLabel(exposed) });
            return list;
        }

        // ---------- layout ----------
        private static void Assign(TNode n, int depth, ref double nextY, int colW)
        {
            n.Depth = depth;
            n.X = Margin + depth * colW;
            if (n.Kids.Count == 0) { n.Y = nextY; nextY += RowH; }
            else { double top = nextY; foreach (var k in n.Kids) Assign(k, depth + 1, ref nextY, colW); n.Y = top; }
        }
        private static int MaxDepthOf(TNode n, int d) => n.Kids.Count == 0 ? d : n.Kids.Max(k => MaxDepthOf(k, d + 1));

        // Column width = enough for the widest port chip to ride the horizontal arrow into its host,
        // clamped so short labels don't leave a sparse map and giant ones don't run away.
        private static int ColWFor(TNode root)
        {
            double max = 0;
            void Walk(TNode n) { foreach (var k in n.Kids) { if (!string.IsNullOrEmpty(k.Port)) { double w = ChipW(k.Port); if (w > max) max = w; } Walk(k); } }
            Walk(root);
            int need = (int)Math.Ceiling(max) + NodeW + Stub + 24;
            return Math.Max(ColW, Math.Min(ColMax, need));
        }

        // ---------- draw ----------
        private static string Draw(TNode root, List<TNode> callers, int W, int H)
        {
            var sb = new StringBuilder();
            sb.Append("<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' width='").Append(W).Append("' height='").Append(H)
              .Append("' viewBox='0 0 ").Append(W).Append(' ').Append(H).Append("' font-family='system-ui,-apple-system,sans-serif'>");
            sb.Append("<defs><marker id='sa' markerWidth='9' markerHeight='9' refX='7' refY='3' orient='auto'><path d='M0,0 L7,3 L0,6 Z' fill='").Append(Dim).Append("'/></marker></defs>");
            sb.Append("<rect width='").Append(W).Append("' height='").Append(H).Append("' fill='").Append(Bg).Append("'/>");

            // caller edges + nodes (above focal, arrow down into focal)
            foreach (var c in callers)
            {
                EdgeLine(sb, c.X + NodeW / 2.0, c.Y + NodeH, root.X + NodeW / 2.0, root.Y, c.Port, true);
                DrawNode(sb, c);
            }
            // tree edges then nodes
            DrawEdges(sb, root);
            DrawNodes(sb, root);

            sb.Append("<text x='").Append(Margin).Append("' y='").Append(H - 8).Append("' fill='").Append(Dim).Append("' font-size='11'>callers above · focal top-left · dependencies fan right — click a server to re-centre</text>");
            sb.Append("</svg>");
            return sb.ToString();
        }

        private static void DrawEdges(StringBuilder sb, TNode n)
        {
            foreach (var k in n.Kids)
            {
                EdgeElbow(sb, n.X + NodeW, n.Y + NodeH / 2.0, k.X, k.Y + NodeH / 2.0, k.Port);
                DrawEdges(sb, k);
            }
        }
        private static void DrawNodes(StringBuilder sb, TNode n) { DrawNode(sb, n); foreach (var k in n.Kids) DrawNodes(sb, k); }

        private static void EdgeElbow(StringBuilder sb, double x1, double y1, double x2, double y2, string port)
        {
            // Turn early (short stub off the parent), then run a long horizontal arrow into the host.
            double bx = x1 + Stub;
            if (bx > x2 - 24) bx = x1 + Math.Max(8, (x2 - x1) * 0.3);
            sb.Append("<path d='M").Append(F(x1)).Append(' ').Append(F(y1)).Append(" H").Append(F(bx)).Append(" V").Append(F(y2)).Append(" H").Append(F(x2))
              .Append("' fill='none' stroke='").Append(Line).Append("' stroke-width='1.6' marker-end='url(#sa)'/>");
            if (!string.IsNullOrEmpty(port))
            {
                // Chip rides the horizontal arrow at the host's level, nudged clear of the arrowhead/node.
                double w = ChipW(port);
                double cx = (bx + x2) / 2.0;
                double rightLimit = x2 - 12 - w / 2.0;
                if (cx > rightLimit) cx = rightLimit;
                PortChip(sb, cx, y2, port);
            }
        }
        private static void EdgeLine(StringBuilder sb, double x1, double y1, double x2, double y2, string port, bool arrow)
        {
            sb.Append("<line x1='").Append(F(x1)).Append("' y1='").Append(F(y1)).Append("' x2='").Append(F(x2)).Append("' y2='").Append(F(y2 - 6))
              .Append("' stroke='").Append(Line).Append("' stroke-width='1.6'").Append(arrow ? " marker-end='url(#sa)'" : "").Append("/>");
            if (!string.IsNullOrEmpty(port)) PortChip(sb, (x1 + x2) / 2.0, (y1 + y2) / 2.0, port);
        }
        private static double ChipW(string port) => port.Length * 6.2 + 10;
        private const int EphemeralFrom = 49152;   // IANA dynamic/private range: a fresh one per outbound connection

        // Build a port chip: list the real service ports (capped), and fold the ephemeral churn into a
        // single "ephemeral xN" so a host that made hundreds of outbound connections doesn't flood the map.
        private static string PortsLabel(IEnumerable<int> ports, int max = 6)
        {
            var distinct = ports.Distinct().ToList();
            var real = distinct.Where(p => p < EphemeralFrom).OrderBy(p => p).Select(PortLabel).ToList();
            int eph = distinct.Count(p => p >= EphemeralFrom);
            string realStr = real.Count <= max ? string.Join(", ", real)
                           : string.Join(", ", real.Take(max)) + " +" + (real.Count - max);
            if (eph > 0)
            {
                string e = "ephemeral ×" + eph;
                return real.Count == 0 ? e : realStr + ", " + e;
            }
            return realStr;
        }
        private static void PortChip(StringBuilder sb, double x, double y, string port)
        {
            double w = ChipW(port);
            sb.Append("<rect x='").Append(F(x - w / 2)).Append("' y='").Append(F(y - 9)).Append("' width='").Append(F(w)).Append("' height='17' rx='3' fill='").Append(Bg).Append("' stroke='").Append(Line).Append("'/>");
            sb.Append("<text x='").Append(F(x)).Append("' y='").Append(F(y + 3)).Append("' fill='").Append(Dim).Append("' font-size='11' text-anchor='middle'>").Append(Esc(port)).Append("</text>");
        }

        private static void DrawNode(StringBuilder sb, TNode n)
        {
            string fill = n.Kind == "focal" ? Focal : n.Kind == "net" ? Net : n.Kind == "exposed" ? Expose
                        : n.Kind == "host" || n.Kind == "more" ? Host : Dev;
            bool link = !string.IsNullOrEmpty(n.Href);
            bool ghost = n.Kind == "ref";
            if (link) sb.Append("<a xlink:href='").Append(n.Href).Append("'>");
            sb.Append("<g").Append(link ? " style='cursor:pointer'" : "").Append(">");
            sb.Append("<rect x='").Append(F(n.X)).Append("' y='").Append(F(n.Y)).Append("' width='").Append(NodeW).Append("' height='").Append(NodeH)
              .Append("' rx='7' fill='").Append(fill).Append("' stroke='").Append(n.Kind == "focal" ? "#8fb6ff" : Line).Append("' stroke-width='").Append(n.Kind == "focal" ? "2" : "1")
              .Append(ghost ? "' stroke-dasharray='4 3" : "").Append("'/>");
            string t = Trunc(n.Label, 22);
            if (string.IsNullOrEmpty(n.Sub))
                sb.Append("<text x='").Append(F(n.X + NodeW / 2.0)).Append("' y='").Append(F(n.Y + NodeH / 2.0 + 4)).Append("' fill='").Append(Txt).Append("' font-size='12' font-weight='600' text-anchor='middle'>").Append(Esc(t)).Append("</text>");
            else
            {
                sb.Append("<text x='").Append(F(n.X + NodeW / 2.0)).Append("' y='").Append(F(n.Y + 17)).Append("' fill='").Append(Txt).Append("' font-size='12' font-weight='600' text-anchor='middle'>").Append(Esc(t)).Append("</text>");
                sb.Append("<text x='").Append(F(n.X + NodeW / 2.0)).Append("' y='").Append(F(n.Y + 31)).Append("' fill='").Append(Dim).Append("' font-size='10' text-anchor='middle'>").Append(Esc(Trunc(n.Sub, 26) + (ghost ? " ↩" : ""))).Append("</text>");
            }
            sb.Append("</g>");
            if (link) sb.Append("</a>");
        }

        // ---------- helpers ----------
        private static string PortLabel(int port) { string s = Resolver.Service(port); return ":" + port + (s.Length > 0 ? " " + s : ""); }
        private static string HostName(Device d, string ip, Func<Conn, string> dns, Func<Conn, string> ptr)
        {
            var c = d.Conns.Values.FirstOrDefault(x => x.HasRemote && x.RemoteIp.ToString() == ip);
            if (c == null) return ip;
            string n = !string.IsNullOrEmpty(dns(c)) ? dns(c) : ptr(c);
            return string.IsNullOrEmpty(n) ? ip : n;
        }
        private static string Empty(string msg) =>
            "<svg xmlns='http://www.w3.org/2000/svg' width='900' height='160' viewBox='0 0 900 160'><rect width='900' height='160' fill='" + Bg +
            "'/><text x='450' y='84' fill='" + Dim + "' font-size='15' text-anchor='middle' font-family='system-ui,sans-serif'>" + Esc(msg) + "</text></svg>";
        private static string F(double v) => v.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture);
        private static string Trunc(string s, int n) => string.IsNullOrEmpty(s) ? "" : (s.Length > n ? s.Substring(0, n - 1) + "…" : s);
        private static string Esc(string s) => (s ?? "").Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
    }
}

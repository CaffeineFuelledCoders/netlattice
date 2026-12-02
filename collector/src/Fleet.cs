using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace Netlattice
{
    internal sealed class Device
    {
        public string Id, Name = "", User = "", Os = "", App = "", SourceIp = "";
        public List<string> LoggedOn = new List<string>();
        public bool SharesHistory;
        public readonly Dictionary<string, WireVisit> History = new Dictionary<string, WireVisit>(StringComparer.OrdinalIgnoreCase);
        public WireInventory Inventory;
        public DateTime InventoryAt = DateTime.MinValue;
        public bool HasInventory { get { return Inventory != null; } }

        /// <summary>Who is signed in to Windows (console first); falls back to the account running Netlattice for older agents.</summary>
        public string LoggedOnText => LoggedOn.Count > 0 ? string.Join(", ", LoggedOn) : (User.Length > 0 ? User + " (Netlattice user)" : "");
        public HashSet<string> Ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public DateTime FirstSeen, LastReport;
        public int Interval = 5, Reports;
        public bool IsSelf;
        public readonly Dictionary<string, Conn> Conns = new Dictionary<string, Conn>();

        public bool Online => (DateTime.Now - LastReport).TotalSeconds <= Math.Max(20, Interval * 3 + 5);
        public string Status => Online ? "Online" : "Offline (last seen " + Ui.T(LastReport) + ")";

        /// <summary>Best address to show: the LAN IPv4 it reported from, else its first IPv4.</summary>
        public string MainIp
        {
            get
            {
                IPAddress ip;
                if (SourceIp.Length > 0 && IPAddress.TryParse(SourceIp, out ip) && !IPAddress.IsLoopback(ip)) return SourceIp;
                var v4 = Ips.FirstOrDefault(s => s.Contains('.') && !s.StartsWith("169.254."));
                return v4 ?? Ips.FirstOrDefault() ?? "";
            }
        }

        public bool ListensOn(int port, bool udp) =>
            Conns.Values.Any(c => c.Active && c.LocalPort == port && (udp ? c.IsUdp : c.IsListening));
    }

    /// <summary>A direct connection between two devices that both run Netlattice.</summary>
    internal sealed class DeviceLink
    {
        public string Key;
        public Device Client, Server;
        public string ClientIp = "", ServerIp = "", ClientProc = "", ServerProc = "", Proto = "TCP";
        public int ClientPort, ServerPort;
        public bool Active, BothSides;
        public DateTime First = DateTime.MaxValue, Last = DateTime.MinValue;
    }

    /// <summary>Everything the collector knows: devices, their connections, and how they relate.</summary>
    internal sealed class Fleet
    {
        public readonly Dictionary<string, Device> Devices = new Dictionary<string, Device>();
        public int MaxHistoryPerDevice = 20000;

        // Guards all access to the fleet. The background loop mutates devices/connections while web
        // request threads read them to render pages; without this, a render enumerating a collection
        // the loop is changing throws and the page comes back blank. Hold it around every read and write.
        public readonly object Sync = new object();

        public Device Apply(Report r, string sourceIp, bool isSelf)
        {
            DateTime now = DateTime.Now;
            string id = string.IsNullOrEmpty(r.Id) ? ("host:" + (r.Host ?? sourceIp)) : r.Id;
            Device d;
            if (!Devices.TryGetValue(id, out d))
            {
                d = new Device { Id = id, FirstSeen = now };
                Devices[id] = d;
            }
            d.Name = string.IsNullOrEmpty(r.Host) ? sourceIp : r.Host;
            d.User = r.User ?? ""; d.Os = r.Os ?? ""; d.App = r.App ?? "";
            d.LoggedOn = r.LoggedOn ?? new List<string>();
            d.SharesHistory = r.HistoryOn;
            if (r.HistoryOn && r.History != null)
                foreach (var v in r.History)
                    if (!string.IsNullOrEmpty(v.H)) d.History[v.H + "|" + v.B + "|" + v.U] = v;
            if (r.Inventory != null) { d.Inventory = r.Inventory; d.InventoryAt = now; }
            d.Interval = r.Interval > 0 ? r.Interval : 5;
            d.IsSelf = isSelf;
            if (!isSelf) d.SourceIp = sourceIp ?? "";
            d.Ips = new HashSet<string>((r.Ips ?? new List<string>()).Where(s => !string.IsNullOrEmpty(s)).Select(StripZone), StringComparer.OrdinalIgnoreCase);
            IPAddress src;
            if (d.SourceIp.Length > 0 && IPAddress.TryParse(d.SourceIp, out src) && !IPAddress.IsLoopback(src)) d.Ips.Add(d.SourceIp);
            d.LastReport = now;
            d.Reports++;

            var seen = new HashSet<string>();
            foreach (var w in r.Conns ?? new List<WireConn>())
            {
                IPAddress li, ri = null;
                // Strip the IPv6 zone index (fe80::…%<iface>); the scope id is interface-local, so keeping it
                // would stop a link-local address matching the same host's address reported from another PC.
                if (!IPAddress.TryParse(StripZone(w.Li ?? ""), out li)) continue;
                if (!string.IsNullOrEmpty(w.Ri)) IPAddress.TryParse(StripZone(w.Ri), out ri);
                string key = w.P + "|" + w.Li + "|" + w.Lp + "|" + (w.Ri ?? "") + "|" + w.Rp + "|" + w.Pid;
                if (!w.X) seen.Add(key);
                Conn c;
                if (!d.Conns.TryGetValue(key, out c))
                {
                    DateTime first = now;
                    DateTime parsed;
                    if (!string.IsNullOrEmpty(w.F) && DateTime.TryParse(w.F, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsed))
                        first = parsed.ToLocalTime();
                    c = new Conn
                    {
                        Key = key, DeviceId = d.Id, Proto = w.P ?? "TCP", LocalIp = li, LocalPort = w.Lp,
                        RemoteIp = ri, RemotePort = w.Rp, Pid = w.Pid, ProcName = w.N ?? "", ProcPath = w.Path ?? "",
                        FirstSeen = first > now ? now : first
                    };
                    d.Conns[key] = c;
                }
                c.State = w.S ?? "";
                if (!string.IsNullOrEmpty(w.U)) c.ProcUser = w.U;
                if (!string.IsNullOrEmpty(w.Dns)) c.DnsName = w.Dns;
                if (!string.IsNullOrEmpty(w.Ptr)) c.PtrName = w.Ptr;
                c.Active = !w.X;
                DateTime last;
                c.LastSeen = w.X && !string.IsNullOrEmpty(w.L) && DateTime.TryParse(w.L, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out last)
                    ? (last.ToLocalTime() > now ? now : last.ToLocalTime()) : now;
            }
            ExpireMissing(d, seen);
            return d;
        }

        private void ExpireMissing(Device d, HashSet<string> seen)
        {
            var drop = new List<string>();
            foreach (var c in d.Conns.Values)
            {
                if (seen != null && seen.Contains(c.Key)) continue;
                c.Active = false;
                if (c.IsUdp || c.IsListening || !c.HasRemote) drop.Add(c.Key);
            }
            foreach (var k in drop) d.Conns.Remove(k);
            int closed = d.Conns.Values.Count(c => !c.Active);
            if (closed > MaxHistoryPerDevice)
                foreach (var k in d.Conns.Values.Where(c => !c.Active).OrderBy(c => c.LastSeen).Take(closed - MaxHistoryPerDevice).Select(c => c.Key).ToList())
                    d.Conns.Remove(k);
        }

        /// <summary>Devices that stopped reporting: their connections are no longer "open".</summary>
        public void ExpireOffline()
        {
            foreach (var d in Devices.Values)
                if (!d.Online && d.Conns.Values.Any(c => c.Active)) ExpireMissing(d, null);
        }

        public void ClearHistory()
        {
            foreach (var d in Devices.Values)
            {
                d.History.Clear();
                foreach (var k in d.Conns.Values.Where(c => !c.Active).Select(c => c.Key).ToList()) d.Conns.Remove(k);
            }
        }

        public void ForgetOffline()
        {
            foreach (var k in Devices.Values.Where(d => !d.Online && !d.IsSelf).Select(d => d.Id).ToList()) Devices.Remove(k);
        }

        /// <summary>Removes devices that haven't reported for longer than the given time (default 2 minutes).</summary>
        public void DropStale(double seconds = 120)
        {
            var cutoff = DateTime.Now.AddSeconds(-seconds);
            foreach (var k in Devices.Values.Where(d => !d.IsSelf && d.LastReport < cutoff).Select(d => d.Id).ToList())
                Devices.Remove(k);
        }

        // ------------------------------------------------------------------ analysis

        /// <summary>Maps every IP address a device has reported to that device.</summary>
        private static string StripZone(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return ip;
            int i = ip.IndexOf('%');
            return i >= 0 ? ip.Substring(0, i) : ip;
        }

        public Dictionary<string, Device> IpOwners()
        {
            var map = new Dictionary<string, Device>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in Devices.Values.OrderByDescending(x => x.LastReport))
                foreach (var ip in d.Ips)
                {
                    IPAddress a;
                    if (!IPAddress.TryParse(ip, out a) || IPAddress.IsLoopback(a)) continue;
                    if (!map.ContainsKey(ip)) map[ip] = d;
                }
            return map;
        }

        public IEnumerable<Conn> AllConns() => Devices.Values.SelectMany(d => d.Conns.Values);

        /// <summary>Direct connections between Netlattice devices, merged so each conversation appears once.</summary>
        public List<DeviceLink> Links()
        {
            var owners = IpOwners();
            var links = new Dictionary<string, DeviceLink>();
            foreach (var a in Devices.Values)
            {
                foreach (var c in a.Conns.Values)
                {
                    if (!c.HasRemote || c.IsUdp || c.IsListening) continue;
                    Device b;
                    if (!owners.TryGetValue(c.RemoteIp.ToString(), out b) || b == a) continue;

                    // which side is the server?
                    bool aServes;
                    if (a.ListensOn(c.LocalPort, false)) aServes = true;
                    else if (b.ListensOn(c.RemotePort, false)) aServes = false;
                    else aServes = Resolver.Service(c.LocalPort).Length > 0 && Resolver.Service(c.RemotePort).Length == 0
                                   || (Resolver.Service(c.RemotePort).Length == 0 && c.LocalPort < c.RemotePort);

                    Device client = aServes ? b : a, server = aServes ? a : b;
                    string cip = aServes ? c.RemoteIp.ToString() : c.LocalIp.ToString();
                    string sip = aServes ? c.LocalIp.ToString() : c.RemoteIp.ToString();
                    int cport = aServes ? c.RemotePort : c.LocalPort;
                    int sport = aServes ? c.LocalPort : c.RemotePort;
                    string key = client.Id + "|" + cip + ":" + cport + ">" + server.Id + "|" + sip + ":" + sport;

                    DeviceLink l;
                    if (!links.TryGetValue(key, out l))
                    {
                        l = new DeviceLink { Key = key, Client = client, Server = server, ClientIp = cip, ServerIp = sip, ClientPort = cport, ServerPort = sport, Proto = c.Proto };
                        links[key] = l;
                    }
                    else l.BothSides = true;
                    if (a == client) l.ClientProc = c.ProcName; else l.ServerProc = c.ProcName;
                    l.Active |= c.Active;
                    if (c.FirstSeen < l.First) l.First = c.FirstSeen;
                    if (c.LastSeen > l.Last) l.Last = c.LastSeen;
                }
            }
            return links.Values.ToList();
        }

        public static string RemoteName(Conn c, Dictionary<string, Device> owners)
        {
            if (!c.HasRemote) return "";
            Device d;
            return owners.TryGetValue(c.RemoteIp.ToString(), out d) ? d.Name : "";
        }
    }
}

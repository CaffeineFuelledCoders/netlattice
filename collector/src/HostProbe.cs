using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Netlattice
{
    /// <summary>What a light active probe learned about a LAN host that is NOT running Netlattice.</summary>
    internal sealed class HostInfo
    {
        public string Ip;
        public string Name;                       // reverse-DNS / connection name, if any
        public bool Responded;                    // at least one port answered
        public List<int> OpenPorts = new List<int>();
        public string Guess;                      // best-effort device/OS guess
        public string Banner;                     // short service banner, if grabbed
        public DateTime Probed;                   // UTC of last probe
    }

    /// <summary>
    /// Best-effort discovery for the green "LAN host" nodes on the map — the machines a Netlattice device
    /// talks to but which do not run an agent, so we otherwise know nothing but an IP. On its own thread it
    /// does a gentle TCP connect-scan of a handful of common ports (one host at a time), a reverse-DNS lookup
    /// and a tiny banner grab, then guesses the kind of device. Results are cached and surfaced in the map
    /// node's hover tooltip. Scanning is the user's own LAN, at their request, and can be turned off.
    /// </summary>
    internal sealed class HostProbe : IDisposable
    {
        private readonly Resolver _res;
        private readonly ConcurrentDictionary<string, HostInfo> _cache = new ConcurrentDictionary<string, HostInfo>();
        private readonly ConcurrentDictionary<string, byte> _targets = new ConcurrentDictionary<string, byte>();
        private Thread _thread;
        private volatile bool _stop;
        public volatile bool Enabled = true;   // flipped live from the Settings page

        // Common, widely-useful ports. Kept short so a sweep stays light on the network.
        private static readonly int[] Ports = { 22, 80, 443, 445, 139, 135, 3389, 53, 21, 23, 548, 631, 9100, 515, 5000, 5001, 8080, 8443, 32400, 1883, 161, 554, 8006 };
        private static readonly Dictionary<int, string> Svc = new Dictionary<int, string>
        {
            {22,"SSH"},{80,"HTTP"},{443,"HTTPS"},{445,"SMB"},{139,"NetBIOS"},{135,"RPC"},{3389,"RDP"},{53,"DNS"},
            {21,"FTP"},{23,"Telnet"},{548,"AFP"},{631,"IPP"},{9100,"JetDirect"},{515,"LPD"},{5000,"UPnP/NAS"},
            {5001,"NAS-TLS"},{8080,"HTTP-alt"},{8443,"HTTPS-alt"},{32400,"Plex"},{1883,"MQTT"},{161,"SNMP"},{554,"RTSP"},{8006,"Proxmox"}
        };

        private const int ReprobeMinutes = 15;
        private const int MaxTargets = 128;

        public HostProbe(Resolver res) { _res = res; }

        public void Start()
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "Netlattice host-probe" };
            _thread.Start();
        }

        /// <summary>Register LAN host IPs to keep probing (called every loop tick with the current set).</summary>
        public void Register(IEnumerable<string> ips)
        {
            if (!Enabled) return;
            foreach (var ip in ips)
            {
                if (_targets.Count >= MaxTargets && !_targets.ContainsKey(ip)) continue;
                _targets[ip] = 1;
            }
        }

        public HostInfo Get(string ip) { HostInfo h; return _cache.TryGetValue(ip, out h) ? h : null; }

        private void Run()
        {
            // small settle delay so the fleet has some connections before the first sweep
            for (int i = 0; i < 10 && !_stop; i++) Thread.Sleep(1000);
            while (!_stop)
            {
                if (!Enabled) { for (int i = 0; i < 5 && !_stop; i++) Thread.Sleep(1000); continue; }
                foreach (var ip in _targets.Keys.ToList())
                {
                    if (_stop || !Enabled) break;
                    var cur = Get(ip);
                    if (cur != null && (DateTime.UtcNow - cur.Probed).TotalMinutes < ReprobeMinutes) continue;
                    try { Probe(ip); } catch { }
                    for (int i = 0; i < 1 && !_stop; i++) Thread.Sleep(300);   // breathe between hosts
                }
                for (int i = 0; i < 20 && !_stop; i++) Thread.Sleep(1000);      // idle between sweeps
            }
        }

        internal void Probe(string ip)
        {
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr)) return;
            var info = new HostInfo { Ip = ip, Probed = DateTime.UtcNow };

            try { info.Name = _res.ReverseName(addr); } catch { }

            // Scan sequentially: on a LAN a closed port RSTs instantly, so this is fast, and it avoids the
            // unreliability of many concurrent outbound connects. The timeout only bites on filtered ports.
            var open = new List<int>();
            foreach (var p in Ports)
            {
                if (_stop) break;
                if (TcpOpen(ip, p, 500)) open.Add(p);
            }
            info.OpenPorts = open;
            info.Responded = info.OpenPorts.Count > 0;

            // tiny banner grab to sharpen the guess (HTTP Server header, or the SSH greeting)
            try
            {
                if (info.OpenPorts.Contains(80)) info.Banner = HttpServer(ip, 80);
                else if (info.OpenPorts.Contains(8080)) info.Banner = HttpServer(ip, 8080);
                if (string.IsNullOrEmpty(info.Banner) && info.OpenPorts.Contains(22)) info.Banner = SshBanner(ip);
            }
            catch { }

            info.Guess = Classify(info);
            _cache[ip] = info;
        }

        internal static bool TcpOpen(string ip, int port, int timeoutMs)
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    var ar = s.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) return false;
                    try { s.EndConnect(ar); return s.Connected; } catch { return false; }
                }
            }
            catch { return false; }
        }

        private static string HttpServer(string ip, int port)
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    var ar = s.BeginConnect(ip, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(600)) return null;
                    try { s.EndConnect(ar); } catch { return null; }
                    if (!s.Connected) return null;
                    s.ReceiveTimeout = s.SendTimeout = 700;
                    byte[] req = Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n");
                    s.Send(req);
                    var buf = new byte[2048];
                    int n = s.Receive(buf);
                    if (n <= 0) return null;
                    string head = Encoding.ASCII.GetString(buf, 0, n);
                    foreach (var line in head.Split('\n'))
                        if (line.StartsWith("Server:", StringComparison.OrdinalIgnoreCase))
                            return Trim(line.Substring(7).Trim(), 48);
                    return null;
                }
            }
            catch { return null; }
        }

        private static string SshBanner(string ip)
        {
            try
            {
                using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    var ar = s.BeginConnect(ip, 22, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(600)) return null;
                    try { s.EndConnect(ar); } catch { return null; }
                    if (!s.Connected) return null;
                    s.ReceiveTimeout = 700;
                    var buf = new byte[256];
                    int n = s.Receive(buf);
                    if (n <= 0) return null;
                    return Trim(Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0].Trim(), 48);
                }
            }
            catch { return null; }
        }

        private static string Classify(HostInfo i)
        {
            bool H(int p) => i.OpenPorts.Contains(p);
            bool win = H(445) || H(139) || H(135) || H(3389);
            bool ssh = H(22);
            string b = (i.Banner ?? "").ToLowerInvariant();

            if (H(9100) || H(631) || H(515)) return "Printer";
            if (H(32400)) return "Plex media server";
            if (H(8006)) return "Proxmox host";
            if (H(548) || (H(5000) && H(5001))) return "NAS (Synology / network storage)";
            if (H(5000) && ssh) return "NAS / Linux appliance";
            if (H(554) && !win) return "IP camera / NVR";
            if (b.Contains("iis") || b.Contains("microsoft")) return "Windows (IIS web server)";
            if (win) return H(3389) ? "Windows PC (RDP enabled)" : "Windows PC / server";
            if (ssh)
            {
                if (b.Contains("ubuntu")) return "Linux (Ubuntu)";
                if (b.Contains("debian")) return "Linux (Debian)";
                if (b.Contains("openssh")) return "Linux / Unix (SSH)";
                return "Linux / Unix (SSH)";
            }
            if (H(53) && (H(80) || H(443))) return "Router / gateway";
            if (H(1883)) return "IoT / smart-home device (MQTT)";
            if (H(161)) return "Managed network device (SNMP)";
            if (H(80) || H(443) || H(8080) || H(8443))
            {
                if (b.Contains("nginx")) return "Web device (nginx)";
                if (b.Contains("apache")) return "Web device (Apache)";
                return "Web device / appliance";
            }
            if (H(23)) return "Legacy device (Telnet)";
            return i.Responded ? "Unidentified device" : null;
        }

        private static string Trim(string s, int n) => string.IsNullOrEmpty(s) ? s : (s.Length > n ? s.Substring(0, n) + "…" : s);

        /// <summary>Build the multi-line hover text for a host node.</summary>
        public string Tooltip(string ip, string mapName)
        {
            var info = Get(ip);
            var sb = new StringBuilder();
            string title = !string.IsNullOrEmpty(mapName) && mapName != ip ? mapName : ip;
            sb.Append(title);
            if (title != ip) sb.Append("\n").Append(ip);
            if (info == null) { sb.Append("\n(probing…)"); return sb.ToString(); }
            if (!string.IsNullOrEmpty(info.Guess)) sb.Append("\nLikely: ").Append(info.Guess);
            if (info.OpenPorts.Count > 0)
            {
                var named = info.OpenPorts.Select(p => Svc.ContainsKey(p) ? p + " " + Svc[p] : p.ToString());
                sb.Append("\nOpen: ").Append(string.Join(" · ", named));
            }
            else sb.Append("\nNo common ports responded");
            if (!string.IsNullOrEmpty(info.Banner)) sb.Append("\n").Append(info.Banner);
            sb.Append("\nProbed ").Append(Ago(info.Probed));
            return sb.ToString();
        }

        private static string Ago(DateTime utc)
        {
            var s = DateTime.UtcNow - utc;
            if (s.TotalSeconds < 90) return "just now";
            if (s.TotalMinutes < 90) return (int)s.TotalMinutes + "m ago";
            if (s.TotalHours < 36) return (int)s.TotalHours + "h ago";
            return (int)s.TotalDays + "d ago";
        }

        public void Dispose() { _stop = true; }
    }
}

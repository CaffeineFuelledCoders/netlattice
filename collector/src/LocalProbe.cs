using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;

namespace Netlattice
{
    /// <summary>
    /// Built-in agent for the host the collector runs on. When enabled — and the host's /proc is
    /// mounted read-only into the container (e.g. -v /proc:/host/proc:ro) — it reads the host's
    /// network namespace TCP tables, maps each socket back to the owning process, and produces a
    /// Report so the server shows up as a device like any agent-reporting PC.
    ///
    /// It is strictly read-only: it opens files under the mounted /proc and never writes anything
    /// to the host. Without the mount it does nothing (and says so), so it is safe to leave enabled.
    /// </summary>
    internal sealed class LocalProbe
    {
        public volatile bool Enabled;
        public string Status = "idle";
        public string MainIp = "";

        private readonly string _proc;        // host /proc mount point, e.g. /host/proc
        private readonly int _interval;
        private readonly string _deviceId;    // stable across restarts (persisted in /config)
        private readonly string _nameOverride;

        public LocalProbe(string hostProc, int intervalSeconds, bool enabled, string nameOverride = "")
        {
            _proc = (string.IsNullOrWhiteSpace(hostProc) ? "/host/proc" : hostProc).TrimEnd('/');
            _interval = Math.Max(5, intervalSeconds);
            Enabled = enabled;
            _nameOverride = nameOverride ?? "";
            _deviceId = new Settings("self.ini").DeviceId();
        }

        public int IntervalSeconds => _interval;

        /// <summary>The host's /proc is reachable when PID 1's net table is readable there.</summary>
        public bool HostProcPresent => File.Exists(_proc + "/1/net/tcp");

        /// <summary>A snapshot Report of the host, or null if the host /proc can't be read.</summary>
        public Report Build()
        {
            if (!HostProcPresent)
            {
                Status = "enabled, but the host /proc is not mounted at " + _proc +
                         " — add a read-only Path mapping /proc → " + _proc;
                return null;
            }

            // Read the HOST network namespace via PID 1 (/host/proc/net/* would be OUR container's ns).
            var rows = new List<Row>();
            ReadTable(_proc + "/1/net/tcp", false, rows);
            ReadTable(_proc + "/1/net/tcp6", true, rows);
            if (rows.Count == 0) { Status = "host /proc mounted but no TCP table rows were readable"; return null; }

            var hostIps = rows
                .Where(r => r.Local != null && !IPAddress.IsLoopback(r.Local)
                            && !r.Local.Equals(IPAddress.Any) && !r.Local.Equals(IPAddress.IPv6Any))
                .Select(r => r.Local.ToString())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            MainIp = PickMain(hostIps);

            var needed = new HashSet<long>(rows.Where(r => r.Inode > 0).Select(r => r.Inode));
            var byInode = MapInodes(needed);

            var conns = new List<WireConn>();
            foreach (var r in rows)
            {
                if (conns.Count >= 5000) break;
                bool listen = r.State == "LISTENING";
                if (listen)
                {
                    if (r.Local != null && IPAddress.IsLoopback(r.Local)) continue;   // local-only service
                }
                else
                {
                    if (r.Remote == null || IPAddress.IsLoopback(r.Remote)) continue; // real connections only
                }
                ProcInfo pi; byInode.TryGetValue(r.Inode, out pi);
                conns.Add(new WireConn
                {
                    P = "TCP",
                    S = r.State,
                    Li = r.Local != null ? r.Local.ToString() : "0.0.0.0",
                    Lp = r.LocalPort,
                    Ri = listen ? null : (r.Remote != null ? r.Remote.ToString() : null),
                    Rp = listen ? 0 : r.RemotePort,
                    Pid = pi != null ? pi.Pid : 0,
                    N = pi != null ? pi.Name : "",
                    Path = pi != null ? pi.Path : "",
                });
            }

            var rep = new Report
            {
                V = Report.ProtocolVersion,
                Id = _deviceId,
                Host = HostName(),
                User = "",
                Os = OsName(),
                App = "Netlattice Collector " + Brand.Version + " (this server)",
                Interval = _interval,
                Time = DateTime.UtcNow.ToString("o"),
                Ips = hostIps,
                Conns = conns,
            };
            Status = "monitoring " + (MainIp.Length > 0 ? MainIp : rep.Host) + " — " + conns.Count + " connection(s)/open port(s)";
            return rep;
        }

        // ---------------------------------------------------------------- /proc/net/tcp parsing

        private sealed class Row
        {
            public IPAddress Local, Remote;
            public int LocalPort, RemotePort;
            public string State;
            public long Inode;
        }

        private static void ReadTable(string path, bool v6, List<Row> into)
        {
            string[] lines;
            try { lines = File.ReadAllLines(path); } catch { return; }
            for (int i = 1; i < lines.Length && into.Count < 20000; i++)   // [0] is the header
            {
                var f = lines[i].Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length < 10) continue;
                string state = StateName(f[3]);
                if (state == null) continue;                // keep only ESTABLISHED / LISTENING
                IPAddress lip, rip; int lport, rport;
                if (!TryAddr(f[1], v6, out lip, out lport)) continue;
                TryAddr(f[2], v6, out rip, out rport);
                long inode = 0; long.TryParse(f[9], out inode);
                into.Add(new Row { Local = lip, LocalPort = lport, Remote = rip, RemotePort = rport, State = state, Inode = inode });
            }
        }

        private static string StateName(string hex)
        {
            switch (hex)
            {
                case "01": return "ESTABLISHED";
                case "0A": return "LISTENING";
                default: return null;
            }
        }

        private static bool TryAddr(string token, bool v6, out IPAddress ip, out int port)
        {
            ip = null; port = 0;
            if (string.IsNullOrEmpty(token)) return false;
            int c = token.LastIndexOf(':');
            if (c <= 0) return false;
            try
            {
                port = Convert.ToInt32(token.Substring(c + 1), 16);
                ip = v6 ? HexV6(token.Substring(0, c)) : HexV4(token.Substring(0, c));
                return ip != null;
            }
            catch { return false; }
        }

        // /proc stores the IPv4 word little-endian: "0100007F" -> 127.0.0.1
        private static IPAddress HexV4(string h)
        {
            if (h.Length != 8) return null;
            byte b0 = Convert.ToByte(h.Substring(0, 2), 16);
            byte b1 = Convert.ToByte(h.Substring(2, 2), 16);
            byte b2 = Convert.ToByte(h.Substring(4, 2), 16);
            byte b3 = Convert.ToByte(h.Substring(6, 2), 16);
            return new IPAddress(new byte[] { b3, b2, b1, b0 });
        }

        // IPv6 is four 32-bit words, each little-endian: reverse the 4 bytes within every 8-hex group.
        private static IPAddress HexV6(string h)
        {
            if (h.Length != 32) return null;
            var o = new byte[16];
            for (int g = 0; g < 4; g++)
            {
                byte w0 = Convert.ToByte(h.Substring(g * 8 + 0, 2), 16);
                byte w1 = Convert.ToByte(h.Substring(g * 8 + 2, 2), 16);
                byte w2 = Convert.ToByte(h.Substring(g * 8 + 4, 2), 16);
                byte w3 = Convert.ToByte(h.Substring(g * 8 + 6, 2), 16);
                o[g * 4 + 0] = w3; o[g * 4 + 1] = w2; o[g * 4 + 2] = w1; o[g * 4 + 3] = w0;
            }
            return new IPAddress(o);
        }

        // ---------------------------------------------------------------- socket inode -> process

        private sealed class ProcInfo { public int Pid; public string Name = ""; public string Path = ""; }

        private Dictionary<long, ProcInfo> MapInodes(HashSet<long> needed)
        {
            var map = new Dictionary<long, ProcInfo>();
            if (needed.Count == 0) return map;
            string[] pids;
            try { pids = Directory.GetDirectories(_proc); } catch { return map; }
            foreach (var pdir in pids)
            {
                if (map.Count >= needed.Count) break;
                string name = Path.GetFileName(pdir);
                int pid;
                if (!int.TryParse(name, out pid)) continue;
                ProcInfo info = null;   // resolved lazily, only if this pid owns a needed socket
                string fd = pdir + "/fd";
                string[] entries;
                try { entries = Directory.GetFileSystemEntries(fd); } catch { continue; }
                foreach (var e in entries)
                {
                    string target;
                    try { target = new FileInfo(e).LinkTarget; } catch { continue; }
                    if (target == null || !target.StartsWith("socket:[")) continue;
                    long ino;
                    if (!long.TryParse(target.Substring(8, target.Length - 9), out ino)) continue;
                    if (!needed.Contains(ino) || map.ContainsKey(ino)) continue;
                    if (info == null) info = Describe(pid, pdir);
                    map[ino] = info;
                    if (map.Count >= needed.Count) break;
                }
            }
            return map;
        }

        private static ProcInfo Describe(int pid, string pdir)
        {
            string comm = "", path = "";
            try { comm = File.ReadAllText(pdir + "/comm").Trim(); } catch { }
            try
            {
                var raw = File.ReadAllText(pdir + "/cmdline");
                if (!string.IsNullOrEmpty(raw))
                {
                    int z = raw.IndexOf('\0');
                    path = z > 0 ? raw.Substring(0, z) : raw.Trim('\0');
                }
            }
            catch { }
            if (comm.Length == 0 && path.Length > 0) comm = Path.GetFileName(path);
            return new ProcInfo { Pid = pid, Name = comm, Path = path };
        }

        // ---------------------------------------------------------------- host identity

        private static string PickMain(List<string> ips)
        {
            if (ips == null || ips.Count == 0) return "";
            foreach (var p in new[] { "192.168.", "10." })
            {
                var m = ips.FirstOrDefault(s => s.StartsWith(p));
                if (m != null) return m;
            }
            // a 172.16-31 LAN, but not Docker's default 172.17/172.18 bridges
            var lan172 = ips.FirstOrDefault(s => s.StartsWith("172.") && !s.StartsWith("172.17.") && !s.StartsWith("172.18."));
            if (lan172 != null) return lan172;
            var anyV4 = ips.FirstOrDefault(s => s.Contains('.') && !s.StartsWith("169.254."));
            return anyV4 ?? ips[0];
        }

        private string HostName()
        {
            if (!string.IsNullOrWhiteSpace(_nameOverride)) return _nameOverride.Trim();
            // The host's real name lives in the host init's UTS namespace. Reading
            // /proc/sys/kernel/hostname returns OUR container's name (the container id), so instead
            // read the host init's own /etc/hostname via /proc/1/root (its filesystem root).
            try { var h = File.ReadAllText(_proc + "/1/root/etc/hostname").Trim(); if (h.Length > 0) return FirstLine(h); } catch { }
            try { var h = File.ReadAllText(_proc + "/sys/kernel/hostname").Trim(); if (h.Length > 0) return h; } catch { }
            return "netlattice-host";
        }

        private static string FirstLine(string s)
        {
            int nl = s.IndexOfAny(new[] { '\r', '\n' });
            return nl >= 0 ? s.Substring(0, nl).Trim() : s.Trim();
        }

        private string OsName()
        {
            try { var r = File.ReadAllText(_proc + "/sys/kernel/osrelease").Trim(); if (r.Length > 0) return "Linux " + r; } catch { }
            return "Linux";
        }
    }
}

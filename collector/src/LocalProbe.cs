using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;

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
        private readonly string _sys;         // host /sys mount point, e.g. /host/sys (hardware inventory)
        private readonly int _interval;
        private readonly string _deviceId;    // stable across restarts (persisted in /config)
        private readonly string _nameOverride;
        private DateTime _lastInv;             // inventory is static-ish: refresh every ~15 min, not every tick

        public LocalProbe(string hostProc, int intervalSeconds, bool enabled, string nameOverride = "", string hostSys = "/host/sys")
        {
            _proc = (string.IsNullOrWhiteSpace(hostProc) ? "/host/proc" : hostProc).TrimEnd('/');
            _sys = (string.IsNullOrWhiteSpace(hostSys) ? "/host/sys" : hostSys).TrimEnd('/');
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
            // Inventory: collect on the first report, then refresh occasionally (it rarely changes).
            if (_lastInv == default(DateTime) || (DateTime.UtcNow - _lastInv).TotalMinutes >= 15)
            {
                try { rep.Inventory = BuildInventory(rep.Host); _lastInv = DateTime.UtcNow; } catch { }
            }

            Status = "monitoring " + (MainIp.Length > 0 ? MainIp : rep.Host) + " — " + conns.Count + " connection(s)/open port(s)";
            return rep;
        }

        // ---------------------------------------------------------------- host inventory (the agent's fields, from Linux sources)

        private WireInventory BuildInventory(string host)
        {
            var inv = new WireInventory
            {
                Name = host,
                CollectedAt = DateTime.UtcNow.ToString("o"),
                CollectedBy = "Netlattice Collector " + Brand.Version + " (this server)",
            };

            // --- identity / DMI (BIOS tables), read from the host's /sys ---
            inv.Manufacturer = SysRead("/class/dmi/id/sys_vendor");
            inv.Model = SysRead("/class/dmi/id/product_name");
            inv.Serial = SysRead("/class/dmi/id/product_serial");
            inv.AssetTag = SysRead("/class/dmi/id/chassis_asset_tag");
            inv.Chassis = ChassisName(SysRead("/class/dmi/id/chassis_type"));
            inv.BiosVersion = SysRead("/class/dmi/id/bios_version");
            inv.BiosDate = SysRead("/class/dmi/id/bios_date");

            // --- CPU / memory ---
            CpuInfo(inv);
            var mem = Grep(ReadProc("/meminfo"), "MemTotal:");
            long kb; if (long.TryParse(DigitsOf(mem), out kb)) inv.RamMB = (int)(kb / 1024);

            // --- OS ---
            inv.OsVersion = ReadProc("/sys/kernel/osrelease");
            string unraid = QuotedValue(ReadHost("/etc/unraid-version"), "version");
            if (unraid.Length > 0) { inv.OsRelease = unraid; inv.OsCaption = "Unraid " + unraid; }
            else inv.OsCaption = KeyValue(ReadHost("/etc/os-release"), "PRETTY_NAME");
            if (inv.OsCaption.Length == 0) inv.OsCaption = ("Linux " + inv.OsVersion).Trim();   // /etc not reachable: fall back to the kernel
            inv.OsArch = RuntimeInformation.OSArchitecture == Architecture.X64 || RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "64-bit" : "32-bit";
            inv.TimeZone = TimeZoneName();
            double up; if (double.TryParse((ReadProc("/uptime").Split(' ').FirstOrDefault() ?? ""), NumberStyles.Float, CultureInfo.InvariantCulture, out up))
                inv.LastBoot = DateTime.Now.AddSeconds(-up).ToString("yyyy-MM-dd HH:mm:ss");

            // --- firmware security ---
            inv.SecureBoot = SecureBoot();
            inv.TpmVersion = TpmVersion();
            inv.Gpu = Gpus();

            // --- storage (raw capacity of the physical disks) ---
            Storage(inv);

            // --- network cards ---
            inv.Nics = Nics();

            return inv;
        }

        private void CpuInfo(WireInventory inv)
        {
            string txt = ReadProc("/cpuinfo");
            if (txt.Length == 0) return;
            int threads = 0;
            var cores = new HashSet<string>();
            string model = "", phys = "0", core = "";
            foreach (var raw in txt.Split('\n'))
            {
                int c = raw.IndexOf(':');
                if (c < 0) continue;
                string k = raw.Substring(0, c).Trim(), v = raw.Substring(c + 1).Trim();
                switch (k)
                {
                    case "processor": threads++; break;
                    case "model name": if (model.Length == 0) model = v; break;
                    case "physical id": phys = v; break;
                    case "core id": core = v; cores.Add(phys + "|" + v); break;
                }
            }
            inv.Cpu = model;
            inv.Threads = threads;
            inv.Cores = cores.Count > 0 ? cores.Count : threads;
        }

        private void Storage(WireInventory inv)
        {
            long totalBytes = 0;
            var parts = new List<string>();
            string blk = SysDir("/block");
            string[] devs;
            try { devs = Directory.GetDirectories(blk); } catch { return; }
            foreach (var d in devs.OrderBy(x => x))
            {
                string name = Path.GetFileName(d);
                if (name.StartsWith("loop") || name.StartsWith("ram") || name.StartsWith("dm-") || name.StartsWith("sr") || name.StartsWith("md")) continue;
                long sectors;
                if (!long.TryParse(SafeRead(d + "/size"), out sectors) || sectors <= 0) continue;
                long bytes = sectors * 512L;
                if (bytes < 1_000_000_000L) continue;   // skip sub-1GB virtual/partition devices
                totalBytes += bytes;
                string model = SafeRead(d + "/device/model");
                if (parts.Count < 16) parts.Add(name + " " + Gb(bytes) + "GB" + (model.Length > 0 ? " " + model : ""));
            }
            inv.DiskTotalGB = totalBytes / (1000L * 1000L * 1000L);
            inv.Disks = string.Join(", ", parts);
        }

        private List<WireNic> Nics()
        {
            var list = new List<WireNic>();
            string net = SysDir("/class/net");
            string[] ifs;
            try { ifs = Directory.GetDirectories(net); } catch { return list; }
            foreach (var i in ifs.OrderBy(x => x))
            {
                string name = Path.GetFileName(i);
                if (name == "lo") continue;
                string mac = SafeRead(i + "/address");
                if (mac.Length == 0 || mac == "00:00:00:00:00:00") continue;
                string speed = SafeRead(i + "/speed");
                string desc = name + (speed.Length > 0 && speed != "-1" ? " (" + speed + " Mbps)" : "");
                list.Add(new WireNic { Mac = mac, Desc = desc, Ips = "" });
            }
            return list;
        }

        private string Gpus()
        {
            var seen = new List<string>();
            try
            {
                foreach (var card in Directory.GetDirectories(SysDir("/class/drm")).Where(d => Path.GetFileName(d).StartsWith("card") && !Path.GetFileName(d).Contains('-')))
                {
                    string v = SafeRead(card + "/device/vendor");
                    string name = v switch { "0x10de" => "NVIDIA", "0x1002" => "AMD", "0x8086" => "Intel", _ => "" };
                    if (name.Length > 0 && !seen.Contains(name)) seen.Add(name);
                }
            }
            catch { }
            return string.Join(", ", seen);
        }

        private string SecureBoot()
        {
            try
            {
                if (!Directory.Exists(SysDir("/firmware/efi"))) return "";   // legacy BIOS
                var f = Directory.GetFiles(SysDir("/firmware/efi/efivars"), "SecureBoot-*").FirstOrDefault();
                if (f == null) return "UEFI";
                var b = File.ReadAllBytes(f);
                return b.Length >= 5 ? (b[4] == 1 ? "On" : "Off") : "UEFI";
            }
            catch { return ""; }
        }

        private string TpmVersion()
        {
            try
            {
                string tpm = SysDir("/class/tpm/tpm0");
                if (!Directory.Exists(tpm)) return "";
                string major = SafeRead(tpm + "/tpm_version_major");
                if (major == "2") return "2.0";
                if (major == "1") return "1.2";
                return "present";
            }
            catch { return ""; }
        }

        private string TimeZoneName()
        {
            string tz = ReadHost("/etc/timezone");
            if (tz.Length > 0) return tz;
            try
            {
                string link = new FileInfo(HostRoot("/etc/localtime")).LinkTarget;
                int z = link != null ? link.IndexOf("zoneinfo/") : -1;
                if (z >= 0) return link.Substring(z + "zoneinfo/".Length);
            }
            catch { }
            return "";
        }

        // ---- small read helpers ----
        // /sys is read from its own read-only mount when present, else via the host init's root as a fallback.
        private string SysDir(string sub) { string a = _sys + sub; return Directory.Exists(a) ? a : _proc + "/1/root/sys" + sub; }
        private string SysRead(string sub) { string v = SafeRead(_sys + sub); return v.Length > 0 ? v : SafeRead(_proc + "/1/root/sys" + sub); }
        private string HostRoot(string path) => _proc + "/1/root" + path;
        private string ReadHost(string path) { try { return FirstLine(File.ReadAllText(HostRoot(path))).Trim(); } catch { return ""; } }
        private string ReadProc(string rel) { try { return File.ReadAllText(_proc + rel).Trim(); } catch { return ""; } }
        private static string SafeRead(string full) { try { return File.ReadAllText(full).Trim(); } catch { return ""; } }
        private static long Gb(long bytes) => bytes / (1000L * 1000L * 1000L);
        private static string DigitsOf(string s) => new string((s ?? "").Where(char.IsDigit).ToArray());
        private static string Grep(string text, string key)
        {
            foreach (var l in (text ?? "").Split('\n')) if (l.StartsWith(key)) return l;
            return "";
        }
        private static string KeyValue(string text, string key)
        {
            foreach (var l in (text ?? "").Split('\n'))
                if (l.StartsWith(key + "=")) return l.Substring(key.Length + 1).Trim().Trim('"');
            return "";
        }
        private static string QuotedValue(string text, string key)
        {
            // e.g. /etc/unraid-version:  version="6.12.10"
            foreach (var l in (text ?? "").Split('\n'))
                if (l.StartsWith(key + "=")) return l.Substring(key.Length + 1).Trim().Trim('"');
            return "";
        }
        private static string ChassisName(string code)
        {
            switch (code)
            {
                case "3": return "Desktop";
                case "4": return "Low Profile Desktop";
                case "6": return "Mini Tower";
                case "7": return "Tower";
                case "8": return "Portable";
                case "9": return "Laptop";
                case "10": return "Notebook";
                case "13": return "All in One";
                case "17": return "Main Server Chassis";
                case "23": return "Rack Mount Server";
                case "28": return "Blade";
                case "": return "";
                default: return "Type " + code;
            }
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

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Netlattice
{
    internal sealed class Conn
    {
        public string Key;
        public string Proto, State;
        public IPAddress LocalIp, RemoteIp;
        public int LocalPort, RemotePort, Pid;
        public string ProcName, ProcPath, ProcUser = "";
        public DateTime FirstSeen, LastSeen;
        public bool Active;

        // set by the collector
        public string DeviceId;
        public string DnsName = "", PtrName = "";

        public bool IsListening => State == "LISTENING";
        public bool IsUdp => Proto.StartsWith("UDP");
        public bool HasRemote => RemoteIp != null && !RemoteIp.Equals(IPAddress.Any) && !RemoteIp.Equals(IPAddress.IPv6Any);
    }

    // ------------------------------------------------------------------ wire format (JSON, one line per report)

    public sealed class Report
    {
        public const int ProtocolVersion = 1;
        public int V { get; set; }
        public string Key { get; set; }
        public string Id { get; set; }
        public string Host { get; set; }
        public string User { get; set; }
        public string Os { get; set; }
        public string App { get; set; }
        public int Interval { get; set; }
        public string Time { get; set; }
        public List<string> Ips { get; set; } = new List<string>();
        public List<string> LoggedOn { get; set; } = new List<string>();   // v2.1+: people signed in to Windows
        public List<WireConn> Conns { get; set; } = new List<WireConn>();
        public bool HistoryOn { get; set; }                                   // v2.2+: this PC shares browser history
        public List<WireVisit> History { get; set; } = new List<WireVisit>();
        public WireInventory Inventory { get; set; }                          // v2.6+: set only when the collector asked for it
    }

    // ---------------------------------------------------------------- inventory (v2.6+)

    public sealed class WireInventory
    {
        public string Name { get; set; }
        public string Domain { get; set; }
        public string Fqdn { get; set; }
        public string Manufacturer { get; set; }
        public string Model { get; set; }
        public string Serial { get; set; }          // BIOS serial / service tag
        public string AssetTag { get; set; }
        public string Chassis { get; set; }         // Desktop, Laptop, Virtual, Server...
        public string Cpu { get; set; }
        public int Cores { get; set; }
        public int Threads { get; set; }
        public int RamMB { get; set; }
        public int RamSlotsUsed { get; set; }
        public long DiskTotalGB { get; set; }
        public long DiskFreeGB { get; set; }
        public string Disks { get; set; }           // per-drive summary
        public string Gpu { get; set; }
        public string OsCaption { get; set; }       // Windows 11 Pro
        public string OsVersion { get; set; }       // 10.0.26100
        public string OsBuild { get; set; }         // 26100.2314 (with UBR = patch level)
        public string OsRelease { get; set; }       // 24H2
        public string OsArch { get; set; }          // 64-bit
        public string InstalledOn { get; set; }     // OS install date
        public string LastBoot { get; set; }
        public string BiosVersion { get; set; }
        public string BiosDate { get; set; }
        public string Antivirus { get; set; }
        public string SecureBoot { get; set; }
        public string TpmVersion { get; set; }
        public string LastPatch { get; set; }       // newest hotfix date
        public int HotfixCount { get; set; }
        public List<string> Hotfixes { get; set; } = new List<string>();   // KB numbers
        public List<WireSoftware> Software { get; set; } = new List<WireSoftware>();
        public List<WireNic> Nics { get; set; } = new List<WireNic>();
        public string LoggedOn { get; set; }
        public string TimeZone { get; set; }
        public string CollectedAt { get; set; }     // UTC ISO
        public string CollectedBy { get; set; }     // "Netlattice Agent 2.6.0"
        public string Error { get; set; }           // non-empty if collection partly failed
    }

    public sealed class WireVisit
    {
        public string H { get; set; }   // host name visited
        public string B { get; set; }   // browser
        public string U { get; set; }   // windows user
        public int C { get; set; }      // page count
        public string F { get; set; }   // first visit (UTC ISO)
        public string L { get; set; }   // last visit (UTC ISO)
    }

    public sealed class WireSoftware
    {
        public string N { get; set; }   // name
        public string V { get; set; }   // version
        public string P { get; set; }   // publisher
        public string D { get; set; }   // install date
    }

    public sealed class WireNic
    {
        public string Mac { get; set; }
        public string Ips { get; set; }
        public string Desc { get; set; }
    }

    public sealed class WireConn
    {
        public string P { get; set; }    // protocol
        public string S { get; set; }    // state
        public string Li { get; set; }   // local ip
        public int Lp { get; set; }
        public string Ri { get; set; }   // remote ip
        public int Rp { get; set; }
        public int Pid { get; set; }
        public string N { get; set; }    // process name
        public string Path { get; set; }
        public string U { get; set; }    // v2.1+: Windows account that owns the process
        public string Dns { get; set; }
        public string Ptr { get; set; }
        public string F { get; set; }    // first seen (UTC, ISO)
        public string L { get; set; }    // v2.2+: last seen (UTC, ISO)
        public bool X { get; set; }      // v2.2+: true = closed since the last report
    }

    internal static class Json
    {
        private static readonly System.Text.Json.JsonSerializerOptions Opts = new System.Text.Json.JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        };
        public static string Serialize(object o) { return System.Text.Json.JsonSerializer.Serialize(o, Opts); }
        public static T Deserialize<T>(string s) { return System.Text.Json.JsonSerializer.Deserialize<T>(s, Opts); }
    }

    // ------------------------------------------------------------------ settings (%APPDATA%\Netlattice\<file>.ini)

    internal sealed class Settings
    {
        private readonly string _path;
        private readonly Dictionary<string, string> _values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public Settings(string fileName)
        {
            string dir = Paths.Data;
            _path = Path.Combine(dir, fileName);
            try
            {
                if (File.Exists(_path))
                    foreach (var line in File.ReadAllLines(_path))
                    {
                        int eq = line.IndexOf('=');
                        if (eq > 0) _values[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim();
                    }
            }
            catch { }
        }

        public string Get(string key, string def = "")
        {
            string v;
            return _values.TryGetValue(key, out v) ? v : def;
        }

        public int GetInt(string key, int def)
        {
            int v;
            return int.TryParse(Get(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : def;
        }

        public void Set(string key, string value) { _values[key] = value ?? ""; }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path));
                File.WriteAllLines(_path, _values.Select(kv => kv.Key + "=" + kv.Value));
            }
            catch { }
        }

        /// <summary>A stable id for this PC so the collector can tell devices apart even if names clash.</summary>
        public string DeviceId()
        {
            string id = Get("DeviceId");
            if (id.Length == 0) { id = Guid.NewGuid().ToString("N"); Set("DeviceId", id); Save(); }
            return id;
        }
    }

    /// <summary>Where the container keeps its settings, cache and lists (the mounted /config volume).</summary>
    internal static class Paths
    {
        public static string Data = "/config";
        static Paths()
        {
            try { System.IO.Directory.CreateDirectory(Data); } catch { }
        }
    }

    internal static class Args
    {
        /// <summary>Very small "--name value" / "--flag" parser.</summary>
        public static Dictionary<string, string> Parse(string[] args)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (!a.StartsWith("-")) continue;
                string name = a.TrimStart('-', '/');
                string val = "true";
                int eq = name.IndexOf('=');
                if (eq > 0) { val = name.Substring(eq + 1); name = name.Substring(0, eq); }
                else if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) val = args[++i];
                d[name] = val;
            }
            return d;
        }
    }
}

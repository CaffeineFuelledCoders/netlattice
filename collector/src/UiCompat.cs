using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace Netlattice
{
    /// <summary>Portable text/data helpers shared by the engine (the Windows build has these plus WinForms extras).</summary>
    internal static class Ui
    {
        public static string T(DateTime d) { return d == DateTime.MinValue ? "" : d.ToString("HH:mm:ss", CultureInfo.InvariantCulture); }
        public static string TD(DateTime d) { return d == DateTime.MinValue ? "" : d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }

        public static bool IsAny(IPAddress ip) { return ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any); }

        public static string Reach(IPAddress ip)
        {
            if (IsAny(ip)) return "All networks";
            if (IPAddress.IsLoopback(ip)) return "This PC only";
            string scope = Resolver.Scope(ip);
            if (scope == "LAN" || scope == "Link-local") return "Local network (" + ip + ")";
            return "This address only (" + ip + ")";
        }

        public static string PortList(IEnumerable<int> ports)
        {
            return string.Join(", ", ports.Distinct().OrderBy(p => p).Select(p =>
            {
                var s = Resolver.Service(p);
                return s.Length > 0 ? p + " (" + s + ")" : p.ToString(CultureInfo.InvariantCulture);
            }));
        }

        public static string HostLabel(string ip, string dns, string ptr)
        {
            string name = dns;
            if (string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(ptr) && !ptr.StartsWith("(")) name = ptr;
            if (string.IsNullOrEmpty(name)) return ip;
            return name.Length > 30 ? "…" + name.Substring(name.Length - 29) : name;
        }

        public static readonly HashSet<int> RiskyPorts = new HashSet<int>
            { 20, 21, 23, 69, 135, 137, 138, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017 };

        public static readonly Dictionary<int, string> PortNotes = new Dictionary<int, string>
        {
            {20, "FTP server: sends passwords in plain text. Turn it off if you don't use it."},
            {21, "FTP server: sends passwords in plain text. Turn it off if you don't use it."},
            {22, "SSH server: fine if you set it up on purpose."},
            {23, "Telnet: unencrypted remote login. Should almost never be open."},
            {53, "DNS server: unusual on a desktop PC unless you run one."},
            {69, "TFTP: file transfer with no password at all."},
            {80, "Web server: check which program is serving it."},
            {123, "Time sync (NTP): normal."},
            {135, "Windows RPC: normal on Windows, but should never be reachable from the internet."},
            {137, "NetBIOS (old Windows file sharing)."},
            {138, "NetBIOS (old Windows file sharing)."},
            {139, "NetBIOS (old Windows file sharing)."},
            {443, "Web server (HTTPS): check which program is serving it."},
            {445, "SMB file/printer sharing: fine on a home LAN, never expose to the internet."},
            {500, "IPsec/VPN: normal if you use a VPN."},
            {1433, "SQL Server database: shouldn't be reachable from other machines unless intended."},
            {1900, "UPnP/SSDP network discovery: normal."},
            {3306, "MySQL database: shouldn't be reachable from other machines unless intended."},
            {3389, "Remote Desktop: a common attack target if reachable from the internet."},
            {3702, "WS-Discovery (finding printers etc.): normal."},
            {4500, "IPsec/VPN: normal if you use a VPN."},
            {5040, "Windows Connected Devices Platform: normal."},
            {5050, "Windows Connected Devices / Xbox: normal."},
            {5353, "mDNS network discovery: normal."},
            {5355, "LLMNR name lookup: normal."},
            {5432, "PostgreSQL database: shouldn't be reachable from other machines unless intended."},
            {5900, "VNC remote control: often weakly protected."},
            {5985, "WinRM remote management (HTTP)."},
            {5986, "WinRM remote management (HTTPS)."},
            {6379, "Redis database: often has no password. Keep it local only."},
            {7680, "Windows Update Delivery Optimisation: normal."},
            {8080, "Web server (alt port): check which program is serving it."},
            {27017, "MongoDB database: shouldn't be reachable from other machines unless intended."},
            {47800, "Netlattice Collector: receives reports from Netlattice on other PCs."}
        };

        public static string PortNote(int port, bool localOnly)
        {
            string note;
            if (!PortNotes.TryGetValue(port, out note))
                note = port >= 49152 ? "Dynamic port: usually a normal Windows or app service." : "";
            if (localOnly && note.Length > 0) note = "Only reachable from this PC. " + note;
            return note;
        }

        
    }
}

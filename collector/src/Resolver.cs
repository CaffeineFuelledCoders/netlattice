using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Netlattice
{
    /// <summary>
    /// Turns IP addresses into names two ways:
    ///  1. Windows DNS cache (ipconfig /displaydns) - the name a program actually asked for, e.g. api.github.com
    ///  2. Reverse DNS (PTR) - the name the IP's owner registered, e.g. lhr48s27-in-f14.1e100.net
    /// </summary>
    internal sealed class Resolver
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _ptr = new System.Collections.Concurrent.ConcurrentDictionary<string, string>();
        private const string Pending = "\u0001";
        public bool ReverseLookupsEnabled { get; set; } = true;

        /// <summary>The name an agent reported for this IP (agents do their own DNS); empty on the server otherwise.</summary>
        public string DnsName(IPAddress ip) { return ""; }

        public string ReverseName(IPAddress ip)
        {
            if (ip == null || !ReverseLookupsEnabled) return "";
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return "";
            string key = ip.ToString();
            string v;
            if (_ptr.TryGetValue(key, out v)) return v == Pending ? "" : v;
            if (_ptr.TryAdd(key, Pending)) System.Threading.Tasks.Task.Run(() => Lookup(ip, key));
            return "";
        }

        private void Lookup(IPAddress ip, string key)
        {
            try
            {
                var entry = System.Net.Dns.GetHostEntry(ip);
                string name = entry.HostName ?? "";
                if (string.Equals(name, key, StringComparison.OrdinalIgnoreCase)) name = "";
                _ptr[key] = name;
            }
            catch { _ptr[key] = ""; }
        }

        public void RefreshDnsCacheAsync() { /* agents resolve their own names; nothing to do on the server */ }

        public static string Scope(IPAddress ip)
        {
            if (ip == null) return "";
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return "—";
            if (IPAddress.IsLoopback(ip)) return "Loopback";
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b[0] == 10) return "LAN";
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return "LAN";
                if (b[0] == 192 && b[1] == 168) return "LAN";
                if (b[0] == 169 && b[1] == 254) return "Link-local";
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return "CGNAT";
                if (b[0] >= 224 && b[0] <= 239) return "Multicast";
                if (b[0] == 255) return "Broadcast";
                return "Internet";
            }
            if (ip.IsIPv6LinkLocal) return "Link-local";
            if (ip.IsIPv6Multicast) return "Multicast";
            byte first = ip.GetAddressBytes()[0];
            if ((first & 0xFE) == 0xFC) return "LAN";
            return "Internet";
        }

        private static readonly Dictionary<int, string> Ports = new Dictionary<int, string>
        {
            {20,"FTP-data"},{21,"FTP"},{22,"SSH"},{23,"Telnet"},{25,"SMTP"},{53,"DNS"},{67,"DHCP"},{69,"TFTP"},{68,"DHCP"},
            {80,"HTTP"},{88,"Kerberos"},{110,"POP3"},{123,"NTP"},{135,"RPC"},{137,"NetBIOS"},{138,"NetBIOS"},
            {139,"NetBIOS"},{143,"IMAP"},{161,"SNMP"},{389,"LDAP"},{443,"HTTPS"},{445,"SMB"},{465,"SMTPS"},
            {500,"IPsec"},{514,"Syslog"},{587,"SMTP-submit"},{636,"LDAPS"},{853,"DNS-over-TLS"},{993,"IMAPS"},
            {995,"POP3S"},{1194,"OpenVPN"},{1433,"SQL Server"},{1900,"SSDP/UPnP"},{3074,"Xbox Live"},
            {3306,"MySQL"},{3389,"RDP"},{3702,"WS-Discovery"},{5040,"Windows CDP"},{3478,"STUN/TURN"},{3479,"STUN/TURN"},{4500,"IPsec NAT-T"},
            {5222,"XMPP"},{5228,"Google Play/FCM"},{5353,"mDNS"},{5355,"LLMNR"},{5432,"PostgreSQL"},
            {5900,"VNC"},{5985,"WinRM"},{5986,"WinRM-HTTPS"},{6379,"Redis"},{7680,"Delivery Optim."},{8008,"HTTP-alt"},{8009,"Chromecast"},
            {8080,"HTTP-alt"},{8443,"HTTPS-alt"},{9000,"HTTP-alt"},{27017,"MongoDB"},{51820,"WireGuard"}
        };

        public static string Service(int port)
        {
            return Ports.TryGetValue(port, out var s) ? s : "";
        }
    }
}

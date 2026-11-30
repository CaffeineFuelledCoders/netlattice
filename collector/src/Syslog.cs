using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Netlattice
{
    /// <summary>RFC 5424 severity levels (0 = most urgent).</summary>
    internal enum Sev { Emergency = 0, Alert = 1, Critical = 2, Error = 3, Warning = 4, Notice = 5, Info = 6, Debug = 7 }

    internal enum SyslogProtocol { Udp, Tcp }

    /// <summary>A port the user wants an alert for whenever it is seen open.</summary>
    internal sealed class PortWatch
    {
        public int Port;
        public string Label = "";
        public override string ToString() { return Label.Length > 0 ? Port + "=" + Label : Port.ToString(CultureInfo.InvariantCulture); }
    }

    /// <summary>All syslog settings, loaded from and saved to the collector's settings file.</summary>
    internal sealed class SyslogConfig
    {
        public bool Enabled;
        public string Host = "";
        public int Port = 514;
        public SyslogProtocol Protocol = SyslogProtocol.Udp;
        public int Facility = 16;                 // local0
        public int EnterpriseId = 32473;          // IANA example PEN (RFC 5612) — replace with your own if you have one

        // websites
        public bool Sites = true;
        public int SiteMinRating = 6;             // report sites rated at or above this
        public Sev SiteSeverity = Sev.Notice;
        public bool SecuritySites = true;         // always report malware/phishing/etc regardless of rating

        // open ports: 0 = off, 1 = all open (network-reachable), 2 = only ports of concern
        public int PortsMode = 2;
        public Sev PortSeverity = Sev.Warning;

        // user port-number alerts
        public List<PortWatch> Watches = new List<PortWatch>();
        public Sev WatchSeverity = Sev.Alert;

        // Pushover push notifications — an extra channel alongside (or instead of) a syslog server
        public bool Pushover;
        public string PushoverToken = "";
        public string PushoverUser = "";
        public Sev PushoverMinSeverity = Sev.Warning;   // only push events this urgent or more (lower number = more urgent)

        /// <summary>A syslog server has been configured.</summary>
        public bool IsValid { get { return Host.Trim().Length > 0; } }
        /// <summary>Pushover is switched on and has both keys.</summary>
        public bool PushoverValid { get { return Pushover && PushoverToken.Trim().Length > 0 && PushoverUser.Trim().Length > 0; } }
        /// <summary>At least one destination (syslog server or Pushover) is ready.</summary>
        public bool AnyDestination { get { return IsValid || PushoverValid; } }

        public void Load(Settings s)
        {
            Enabled = s.Get("Syslog.Enabled") == "1";
            Host = s.Get("Syslog.Host");
            Port = s.GetInt("Syslog.Port", 514);
            Protocol = s.Get("Syslog.Protocol", "udp").Equals("tcp", StringComparison.OrdinalIgnoreCase) ? SyslogProtocol.Tcp : SyslogProtocol.Udp;
            Facility = s.GetInt("Syslog.Facility", 16);
            EnterpriseId = s.GetInt("Syslog.Enterprise", 32473);
            Sites = s.Get("Syslog.Sites", "1") == "1";
            SiteMinRating = Math.Max(1, Math.Min(10, s.GetInt("Syslog.SiteMinRating", 6)));
            SiteSeverity = (Sev)s.GetInt("Syslog.SiteSeverity", (int)Sev.Notice);
            SecuritySites = s.Get("Syslog.SecuritySites", "1") == "1";
            PortsMode = s.GetInt("Syslog.PortsMode", 2);
            PortSeverity = (Sev)s.GetInt("Syslog.PortSeverity", (int)Sev.Warning);
            WatchSeverity = (Sev)s.GetInt("Syslog.WatchSeverity", (int)Sev.Alert);
            Watches = ParseWatches(s.Get("Syslog.Watches"));
            Pushover = s.Get("Syslog.Pushover") == "1";
            PushoverToken = s.Get("Syslog.PushoverToken");
            PushoverUser = s.Get("Syslog.PushoverUser");
            PushoverMinSeverity = (Sev)s.GetInt("Syslog.PushoverMinSeverity", (int)Sev.Warning);
        }

        public void Save(Settings s)
        {
            s.Set("Syslog.Enabled", Enabled ? "1" : "0");
            s.Set("Syslog.Host", Host);
            s.Set("Syslog.Port", Port.ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.Protocol", Protocol == SyslogProtocol.Tcp ? "tcp" : "udp");
            s.Set("Syslog.Facility", Facility.ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.Enterprise", EnterpriseId.ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.Sites", Sites ? "1" : "0");
            s.Set("Syslog.SiteMinRating", SiteMinRating.ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.SiteSeverity", ((int)SiteSeverity).ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.SecuritySites", SecuritySites ? "1" : "0");
            s.Set("Syslog.PortsMode", PortsMode.ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.PortSeverity", ((int)PortSeverity).ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.WatchSeverity", ((int)WatchSeverity).ToString(CultureInfo.InvariantCulture));
            s.Set("Syslog.Watches", string.Join(", ", Watches.Select(w => w.ToString())));
            s.Set("Syslog.Pushover", Pushover ? "1" : "0");
            s.Set("Syslog.PushoverToken", PushoverToken);
            s.Set("Syslog.PushoverUser", PushoverUser);
            s.Set("Syslog.PushoverMinSeverity", ((int)PushoverMinSeverity).ToString(CultureInfo.InvariantCulture));
            s.Save();
        }

        public static List<PortWatch> ParseWatches(string text)
        {
            var list = new List<PortWatch>();
            foreach (var part in (text ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string p = part.Trim();
                if (p.Length == 0) continue;
                string label = "";
                int eq = p.IndexOf('=');
                if (eq > 0) { label = p.Substring(eq + 1).Trim(); p = p.Substring(0, eq).Trim(); }
                int port;
                if (int.TryParse(p, NumberStyles.Integer, CultureInfo.InvariantCulture, out port) && port > 0 && port < 65536)
                    list.Add(new PortWatch { Port = port, Label = label });
            }
            return list;
        }
    }

    /// <summary>
    /// Formats and sends RFC 5424 syslog messages to a destination, over UDP (RFC 5426) or TCP with
    /// octet-counting framing (RFC 6587). Messages are queued and sent on a background thread so the UI
    /// never blocks; syslog is best-effort, so a message is dropped (with a status note) if the
    /// destination is unreachable.
    /// </summary>
    internal sealed class SyslogSender : IDisposable
    {
        private readonly SyslogConfig _cfg;
        private readonly string _host;
        private readonly BlockingCollection<byte[]> _queue = new BlockingCollection<byte[]>(5000);
        private readonly Thread _thread;
        private volatile bool _stop;
        private TcpClient _tcp;
        private UdpClient _udp;

        public volatile string Status = "idle";
        public int Sent, Failed;

        /// <summary>Overrides the actual network send, for testing. Receives the fully framed bytes.</summary>
        public Action<byte[]> SendOverride;

        public SyslogSender(SyslogConfig cfg)
        {
            _cfg = cfg;
            _host = cfg.Host.Trim();
            _thread = new Thread(Run) { IsBackground = true, Name = "Netlattice syslog" };
            _thread.Start();
        }

        public void Emit(Sev sev, string msgid, IEnumerable<KeyValuePair<string, string>> sd, string text)
        {
            try
            {
                byte[] frame = Frame(Format(sev, msgid, sd, text));
                if (!_queue.TryAdd(frame)) Failed++;   // queue full: drop (destination is down)
            }
            catch { Failed++; }
        }

        // ---------------------------------------------------------------- RFC 5424 formatting

        public string Format(Sev sev, string msgid, IEnumerable<KeyValuePair<string, string>> sd, string text)
        {
            int pri = _cfg.Facility * 8 + (int)sev;
            string ts = DateTimeOffset.Now.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture);
            string host = Ascii(Environment.MachineName, 255);
            string app = "Netlattice";
            string procid = Ascii(ProcId(), 128);
            string mid = Ascii(msgid, 32);

            string sdStr = "-";
            var pairs = sd == null ? null : sd.Where(p => !string.IsNullOrEmpty(p.Value)).ToList();
            if (pairs != null && pairs.Count > 0)
            {
                var sb = new StringBuilder();
                sb.Append("[netlattice@").Append(_cfg.EnterpriseId.ToString(CultureInfo.InvariantCulture));
                foreach (var p in pairs)
                    sb.Append(' ').Append(SdName(p.Key)).Append("=\"").Append(SdValue(p.Value)).Append('"');
                sb.Append(']');
                sdStr = sb.ToString();
            }

            // BOM marks the MSG as UTF-8, per RFC 5424
            return "<" + pri + ">1 " + ts + " " + host + " " + app + " " + procid + " " + mid + " " + sdStr + " ﻿" + (text ?? "");
        }

        private byte[] Frame(string msg)
        {
            byte[] body = Encoding.UTF8.GetBytes(msg);
            if (_cfg.Protocol == SyslogProtocol.Tcp)
            {
                // RFC 6587 octet-counting: MSG-LEN SP SYSLOG-MSG
                byte[] prefix = Encoding.ASCII.GetBytes(body.Length.ToString(CultureInfo.InvariantCulture) + " ");
                var framed = new byte[prefix.Length + body.Length];
                Buffer.BlockCopy(prefix, 0, framed, 0, prefix.Length);
                Buffer.BlockCopy(body, 0, framed, prefix.Length, body.Length);
                return framed;
            }
            return body;   // UDP: one datagram per message
        }

        private static string ProcId()
        {
            try { return Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture); } catch { return "-"; }
        }

        // header fields are PRINTUSASCII, no spaces
        private static string Ascii(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "-";
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                if (c >= 33 && c <= 126) sb.Append(c);
                else if (c == ' ') sb.Append('_');
                if (sb.Length >= max) break;
            }
            return sb.Length == 0 ? "-" : sb.ToString();
        }

        private static string SdName(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s)
                if (c >= 33 && c <= 126 && c != '=' && c != ' ' && c != ']' && c != '"') sb.Append(c);
            return sb.Length == 0 ? "x" : sb.ToString();
        }

        private static string SdValue(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                if (c == '\\' || c == '"' || c == ']') sb.Append('\\');
                if (c == '\n' || c == '\r') { sb.Append(' '); continue; }
                sb.Append(c);
            }
            return sb.ToString();
        }

        // ---------------------------------------------------------------- transport

        private void Run()
        {
            foreach (var frame in _queue.GetConsumingEnumerable())
            {
                if (_stop) break;
                try
                {
                    if (SendOverride != null) { SendOverride(frame); Sent++; Status = "ok"; continue; }
                    if (_cfg.Protocol == SyslogProtocol.Udp) SendUdp(frame);
                    else SendTcp(frame);
                    Sent++;
                    Status = "sending to " + _host + ":" + _cfg.Port + "/" + _cfg.Protocol.ToString().ToLowerInvariant();
                }
                catch (Exception ex)
                {
                    Failed++;
                    Status = "cannot reach " + _host + ":" + _cfg.Port + " (" + ex.Message + ")";
                    CloseTcp();
                    Thread.Sleep(500);
                }
            }
        }

        private void SendUdp(byte[] frame)
        {
            if (_udp == null) _udp = new UdpClient();
            _udp.Send(frame, frame.Length, _host, _cfg.Port);
        }

        private void SendTcp(byte[] frame)
        {
            if (_tcp == null || !_tcp.Connected)
            {
                CloseTcp();
                _tcp = new TcpClient();
                var ar = _tcp.BeginConnect(_host, _cfg.Port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(4000)) throw new IOException("connect timed out");
                _tcp.EndConnect(ar);
            }
            var stream = _tcp.GetStream();
            stream.Write(frame, 0, frame.Length);
            stream.Flush();
        }

        private void CloseTcp()
        {
            try { if (_tcp != null) _tcp.Close(); } catch { }
            _tcp = null;
        }

        public void Dispose()
        {
            _stop = true;
            _queue.CompleteAdding();
            try { _udp?.Close(); } catch { }
            CloseTcp();
        }
    }

    /// <summary>
    /// Sends push notifications through the Pushover API (https://pushover.net). Messages are queued and sent
    /// on a background thread, gently throttled so a burst of alerts doesn't flood the user's phone. Best-effort,
    /// like syslog: a message is dropped (with a status note) if Pushover can't be reached.
    /// </summary>
    internal sealed class PushoverSender : IDisposable
    {
        private const string Endpoint = "https://api.pushover.net/1/messages.json";
        private readonly string _token, _user;
        private readonly BlockingCollection<Msg> _queue = new BlockingCollection<Msg>(1000);
        private readonly Thread _thread;
        private volatile bool _stop;

        public volatile string Status = "idle";
        public int Sent, Failed;

        /// <summary>Overrides the actual HTTP call, for testing. Receives (priority, title, message).</summary>
        public Action<int, string, string> SendOverride;

        private struct Msg { public int Priority; public string Title; public string Text; }

        public PushoverSender(string token, string user)
        {
            _token = token; _user = user;
            _thread = new Thread(Run) { IsBackground = true, Name = "Netlattice pushover" };
            _thread.Start();
        }

        public void Push(int priority, string title, string text)
        {
            try { if (!_queue.TryAdd(new Msg { Priority = priority, Title = title, Text = text })) Failed++; }
            catch { Failed++; }
        }

        private void Run()
        {
            foreach (var m in _queue.GetConsumingEnumerable())
            {
                if (_stop) break;
                try
                {
                    if (SendOverride != null) { SendOverride(m.Priority, m.Title, m.Text); Sent++; Status = "ok"; }
                    else { Post(m); Sent++; Status = "sent " + Sent + " to Pushover"; }
                }
                catch (Exception ex)
                {
                    Failed++;
                    Status = "Pushover error: " + ex.Message;
                }
                Thread.Sleep(1200);   // be gentle: at most ~1 push per 1.2s
            }
        }

        private void Post(Msg m)
        {
            var req = (HttpWebRequest)WebRequest.Create(Endpoint);
            req.Method = "POST";
            req.ContentType = "application/x-www-form-urlencoded";
            req.UserAgent = "NetlatticeCollector";
            req.Timeout = 15000;
            string title = m.Title ?? "Netlattice";
            if (title.Length > 250) title = title.Substring(0, 250);
            string text = m.Text ?? "";
            if (text.Length > 1024) text = text.Substring(0, 1024);
            string body = "token=" + Esc(_token) + "&user=" + Esc(_user) +
                          "&title=" + Esc(title) + "&message=" + Esc(text) +
                          "&priority=" + m.Priority.ToString(CultureInfo.InvariantCulture);
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            using (var st = req.GetRequestStream()) st.Write(bytes, 0, bytes.Length);
            try
            {
                using (var r = (HttpWebResponse)req.GetResponse()) { int code = (int)r.StatusCode; if (code < 200 || code >= 300) throw new IOException("HTTP " + code); }
            }
            catch (WebException wex)
            {
                var r = wex.Response as HttpWebResponse;
                int code = r != null ? (int)r.StatusCode : 0;
                if (r != null) r.Close();
                throw new IOException(code == 0 ? wex.Message : ("HTTP " + code + " (check your token and user key)"));
            }
        }

        private static string Esc(string s) { return Uri.EscapeDataString(s ?? ""); }

        public void Dispose()
        {
            _stop = true;
            _queue.CompleteAdding();
        }
    }
}

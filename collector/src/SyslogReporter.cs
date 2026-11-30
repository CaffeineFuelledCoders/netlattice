using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace Netlattice
{
    /// <summary>
    /// Decides which events become syslog messages and sends them. Called each refresh with the freshly
    /// built site ratings and the device list. Events are edge-triggered: each distinct event is sent once
    /// (a site per device per day; an open port per device until it closes; a watched port until it closes),
    /// so the destination isn't flooded every couple of seconds.
    /// </summary>
    internal sealed class SyslogReporter : IDisposable
    {
        private SyslogConfig _cfg;
        private SyslogSender _sender;
        private PushoverSender _push;
        private readonly HashSet<string> _sent = new HashSet<string>();
        private readonly HashSet<string> _openLastScan = new HashSet<string>();

        // Optional durable dedup gate. When set (Docker DB mode), it returns true the first time a
        // once-per-day alert key is seen and false thereafter, so a container/service restart does not
        // re-raise site alerts already sent today. Left null on the Windows home build: behaviour unchanged.
        public Func<string, bool> DurableGate;

        public SyslogConfig Config { get { return _cfg; } }
        public SyslogSender Sender { get { return _sender; } }
        public PushoverSender Pushover { get { return _push; } }
        public bool Running { get { return _sender != null || _push != null; } }
        public string Status
        {
            get
            {
                if (_cfg == null || !_cfg.Enabled) return "off";
                if (!_cfg.AnyDestination) return "no destination set";
                var parts = new List<string>();
                if (_sender != null) parts.Add("syslog: " + _sender.Status + " (" + _sender.Sent + " sent" + (_sender.Failed > 0 ? ", " + _sender.Failed + " failed" : "") + ")");
                if (_push != null) parts.Add("Pushover: " + _push.Status + " (" + _push.Sent + " sent" + (_push.Failed > 0 ? ", " + _push.Failed + " failed" : "") + ")");
                return parts.Count > 0 ? string.Join("  ·  ", parts) : "starting";
            }
        }

        public void Apply(SyslogConfig cfg)
        {
            _cfg = cfg;
            Stop();
            if (cfg.Enabled && cfg.IsValid) _sender = new SyslogSender(cfg);
            if (cfg.Enabled && cfg.PushoverValid) _push = new PushoverSender(cfg.PushoverToken.Trim(), cfg.PushoverUser.Trim());
            if (_sender != null || _push != null)
                Emit(Sev.Notice, "START", null, "Netlattice alerting started on " + Environment.MachineName);
        }

        public void Stop()
        {
            if (_sender != null) { _sender.Dispose(); _sender = null; }
            if (_push != null) { _push.Dispose(); _push = null; }
        }

        public void Dispose() { Stop(); }

        private void Emit(Sev sev, string msgid, IEnumerable<KeyValuePair<string, string>> sd, string text)
        {
            if (_sender != null) _sender.Emit(sev, msgid, sd, text);
            if (_push != null && _cfg != null && (int)sev <= (int)_cfg.PushoverMinSeverity)
                _push.Push(PushPriority(sev), PushTitle(msgid), text);
        }

        /// <summary>Maps a syslog severity to a Pushover priority: urgent -> high, normal -> default, low -> quiet.</summary>
        private static int PushPriority(Sev sev) { return (int)sev <= (int)Sev.Alert ? 1 : (int)sev <= (int)Sev.Warning ? 0 : -1; }

        private static string PushTitle(string msgid)
        {
            switch (msgid)
            {
                case "SITE": return "Netlattice · website alert";
                case "PORT": return "Netlattice · open port";
                case "PORTWATCH": return "Netlattice · watched port open";
                case "TEST": return "Netlattice · test";
                default: return "Netlattice";
            }
        }

        private static KeyValuePair<string, string> P(string k, string v) { return new KeyValuePair<string, string>(k, v); }

        /// <summary>Sends a one-off test message so the user can confirm the destination receives it.</summary>
        public void SendTest()
        {
            if (_cfg == null) return;
            if (_sender == null && _cfg.IsValid) _sender = new SyslogSender(_cfg);
            if (_push == null && _cfg.PushoverValid) _push = new PushoverSender(_cfg.PushoverToken.Trim(), _cfg.PushoverUser.Trim());
            if (_sender != null) _sender.Emit(Sev.Info, "TEST", new[] { P("device", Environment.MachineName) },
                "Netlattice syslog test message (RFC 5424) from " + Environment.MachineName);
            if (_push != null) _push.Push(0, PushTitle("TEST"),
                "Netlattice test alert from " + Environment.MachineName + " — Pushover is working.");
        }

        // ---------------------------------------------------------------- the scan

        public void Scan(List<SiteRow> sites, IEnumerable<Device> devices, Dictionary<string, Device> owners)
        {
            if (!Running || _cfg == null || !_cfg.Enabled) return;
            string today = DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

            // ---- websites rated at/above the threshold (and always security risks)
            if (_cfg.Sites || _cfg.SecuritySites)
            {
                foreach (var r in sites)
                {
                    bool security = r.Score.Security != null && r.Score.Security.Length > 0;
                    bool overThreshold = r.Score.Score >= _cfg.SiteMinRating;
                    if (!(security && _cfg.SecuritySites) && !(overThreshold && _cfg.Sites)) continue;

                    string key = "site|" + r.Device.Id + "|" + r.Website + "|" + today;
                    if (!_sent.Add(key)) continue;
                    if (DurableGate != null && !DurableGate(key)) continue;

                    // A site that crosses the reporting threshold is at least a Warning, so it isn't
                    // filtered out below port alerts; a flagged security risk escalates to Critical.
                    // If the user has set an even more urgent site severity, that wins.
                    Sev sev = security ? Sev.Critical : (Sev)Math.Min((int)Sev.Warning, (int)_cfg.SiteSeverity);
                    var sd = new[]
                    {
                        P("device", r.Device.Name), P("user", r.ProcUsers.Length > 0 ? r.ProcUsers : r.LoggedOn),
                        P("site", r.Website), P("rating", r.Score.Score >= 1 ? r.Score.Score.ToString(CultureInfo.InvariantCulture) : ""),
                        P("class", r.Score.Classification), P("risk", r.Score.Security), P("evidence", r.Evidence),
                    };
                    string text = r.Device.Name + " visited " + r.Website +
                        (r.Score.Score >= 1 ? " (rated " + r.Score.Score + "/10: " + r.Score.Classification + ")" : "") +
                        (security ? " SECURITY RISK: " + r.Score.Security : "") +
                        (r.LoggedOn.Length > 0 ? " [user " + r.LoggedOn + "]" : "");
                    Emit(sev, "SITE", sd, text);
                }
            }

            // ---- open ports and user port-watch alerts
            var watchPorts = _cfg.Watches.ToDictionary(w => w.Port, w => w.Label);
            var openNow = new HashSet<string>();
            foreach (var d in devices)
            {
                foreach (var c in d.Conns.Values)
                {
                    if (!c.Active || !(c.IsListening || c.IsUdp)) continue;
                    bool localOnly = IPAddress.IsLoopback(c.LocalIp);
                    bool reachable = !localOnly;
                    bool concern = Ui.RiskyPorts.Contains(c.LocalPort) && reachable && !c.IsUdp;
                    string portKey = d.Id + "|" + c.LocalIp + "|" + c.Proto + "|" + c.LocalPort;

                    // user-defined port alert: fire whenever a watched port is seen open (re-fires after it closes)
                    string wlabel;
                    if (watchPorts.TryGetValue(c.LocalPort, out wlabel))
                    {
                        openNow.Add("watch|" + portKey);
                        if (!_openLastScan.Contains("watch|" + portKey))
                        {
                            var sd = new[]
                            {
                                P("device", d.Name), P("port", c.LocalPort.ToString(CultureInfo.InvariantCulture)),
                                P("protocol", c.Proto), P("service", Resolver.Service(c.LocalPort)),
                                P("process", c.ProcName), P("boundto", c.LocalIp.ToString()), P("reachable", Ui.Reach(c.LocalIp)),
                                P("label", wlabel),
                            };
                            Emit(_cfg.WatchSeverity, "PORTWATCH", sd,
                                "ALERT: watched port " + c.LocalPort + (wlabel.Length > 0 ? " (" + wlabel + ")" : "") +
                                " open on " + d.Name + " [" + Ui.Reach(c.LocalIp) + ", " + c.ProcName + "]");
                        }
                    }

                    // open-port reporting (all reachable, or only ports of concern)
                    bool report = _cfg.PortsMode == 1 ? reachable : _cfg.PortsMode == 2 ? concern : false;
                    if (report)
                    {
                        string key = "port|" + portKey;
                        if (_sent.Add(key))
                        {
                            Sev sev = concern ? _cfg.PortSeverity : Sev.Info;
                            var sd = new[]
                            {
                                P("device", d.Name), P("port", c.LocalPort.ToString(CultureInfo.InvariantCulture)),
                                P("protocol", c.Proto), P("service", Resolver.Service(c.LocalPort)),
                                P("process", c.ProcName), P("boundto", c.LocalIp.ToString()), P("reachable", Ui.Reach(c.LocalIp)),
                                P("concern", concern ? "yes" : "no"),
                            };
                            Emit(sev, "PORT", sd,
                                d.Name + " open port " + c.Proto + "/" + c.LocalPort +
                                (Resolver.Service(c.LocalPort).Length > 0 ? " (" + Resolver.Service(c.LocalPort) + ")" : "") +
                                " " + Ui.Reach(c.LocalIp) + ", " + c.ProcName + (concern ? " - PORT OF CONCERN" : ""));
                        }
                    }
                }
            }

            // watched ports that have closed can alert again next time they open
            _openLastScan.Clear();
            foreach (var k in openNow) _openLastScan.Add(k);
            // forget closed open-ports so they re-report if they reopen
            _sent.RemoveWhere(k => k.StartsWith("port|") && !openNow.Contains("watch|" + k.Substring(5)) && !StillOpen(k, devices));
        }

        private static bool StillOpen(string sentKey, IEnumerable<Device> devices)
        {
            // sentKey = "port|<deviceId>|<ip>|<proto>|<port>"
            string body = sentKey.Substring(5);
            int firstBar = body.IndexOf('|');
            if (firstBar < 0) return false;
            string devId = body.Substring(0, firstBar);
            var d = devices.FirstOrDefault(x => x.Id == devId);
            if (d == null) return false;
            return d.Conns.Values.Any(c => c.Active && (c.IsListening || c.IsUdp) &&
                (devId + "|" + c.LocalIp + "|" + c.Proto + "|" + c.LocalPort) == body);
        }

        public static readonly string[] SeverityNames =
            { "Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug" };
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace Netlattice
{
    /// <summary>
    /// Remembers which flagged (website, device) findings the user has acknowledged, so they can be
    /// cleared from the "not safe for work" view. Persisted as one key per line in acknowledged.txt.
    /// </summary>
    internal sealed class Acks
    {
        private readonly HashSet<string> _set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly string _path;
        private readonly object _lock = new object();

        public Acks(string dataDir) { _path = Path.Combine(dataDir ?? ".", "acknowledged.txt"); Load(); }

        public bool Has(string key) { lock (_lock) { return key != null && _set.Contains(key); } }
        public int Count { get { lock (_lock) { return _set.Count; } } }
        public void Add(string key) { if (string.IsNullOrEmpty(key)) return; lock (_lock) { if (_set.Add(key)) Save(); } }
        public void Remove(string key) { lock (_lock) { if (_set.Remove(key)) Save(); } }
        public void Clear() { lock (_lock) { if (_set.Count > 0) { _set.Clear(); Save(); } } }

        private void Load() { try { if (File.Exists(_path)) foreach (var l in File.ReadAllLines(_path)) { var k = l.Trim(); if (k.Length > 0) _set.Add(k); } } catch { } }
        private void Save() { try { File.WriteAllLines(_path, _set.ToArray()); } catch { } }
    }

    /// <summary>One website used by one device (from network connections and/or browser history), with its rating.</summary>
    internal sealed class SiteRow
    {
        public string Key, Website, Hosts, Ips, Programs, ProcUsers, LoggedOn, Ports, Evidence;
        public Device Device;
        public SiteScore Score;
        public int Open, Seen, Pages;
        public DateTime First, Last;
        public bool HasName;
        public bool Acked;

        public string Band =>
            Score.Score >= 8 ? "unsafe" : Score.Score >= 5 ? "questionable" : Score.Score >= 1 ? "fine" : "unrated";

        public string RatingText =>
            Score.Score >= 1 ? Score.Score + " / 10" : (Score.Pending ? "…" : "–");
    }

    internal static class SiteGroups
    {
        public static readonly string[] BandOrder = { "unsafe", "questionable", "fine", "unrated" };
        public static readonly Dictionary<string, string> BandTitle = new Dictionary<string, string>
        {
            { "unsafe", "Not safe for work (8–10)" },
            { "questionable", "Questionable (5–7)" },
            { "fine", "Work-safe (1–4)" },
            { "unrated", "Not rated" }
        };

        private static DateTime Iso(string s)
        {
            DateTime d;
            return DateTime.TryParse(s ?? "", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out d) ? d.ToLocalTime() : DateTime.MinValue;
        }

        /// <summary>Groups every device's internet connections and browser history by website (registrable domain) and rates each one.</summary>
        public static List<SiteRow> Build(Fleet fleet, SiteRater rater, Dictionary<string, Device> owners,
                                          Func<Conn, string> dns, Func<Conn, string> ptr, bool includeClosed, Acks acks = null)
        {
            var conns = new Dictionary<string, List<Conn>>();
            var visits = new Dictionary<string, List<WireVisit>>();
            var devOf = new Dictionary<string, Device>();
            foreach (var d in fleet.Devices.Values)
            {
                foreach (var c in d.Conns.Values)
                {
                    if (!c.HasRemote || c.IsListening || c.IsUdp) continue;
                    if (!c.Active && !includeClosed) continue;
                    string scope = Resolver.Scope(c.RemoteIp);
                    if (scope != "Internet" || owners.ContainsKey(c.RemoteIp.ToString())) continue;
                    string host = HostOf(c, dns, ptr);
                    string site = DomainUtil.Registrable(host) ?? c.RemoteIp.ToString();
                    string key = d.Id + "|" + site;
                    List<Conn> list;
                    if (!conns.TryGetValue(key, out list)) { list = new List<Conn>(); conns[key] = list; }
                    list.Add(c);
                    devOf[key] = d;
                }
                if (!includeClosed) continue;   // history is a record of the past: shown with "Keep closed"
                foreach (var v in d.History.Values)
                {
                    string site = DomainUtil.Registrable(v.H);
                    if (site == null) continue;
                    string key = d.Id + "|" + site;
                    List<WireVisit> list;
                    if (!visits.TryGetValue(key, out list)) { list = new List<WireVisit>(); visits[key] = list; }
                    list.Add(v);
                    devOf[key] = d;
                }
            }

            var rows = new List<SiteRow>();
            foreach (var key in devOf.Keys)
            {
                Device d = devOf[key];
                List<Conn> g; List<WireVisit> h;
                conns.TryGetValue(key, out g); visits.TryGetValue(key, out h);
                g = g ?? new List<Conn>(); h = h ?? new List<WireVisit>();

                var hosts = g.Select(c => HostOf(c, dns, ptr)).Concat(h.Select(v => v.H))
                             .Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                string site = key.Substring(key.IndexOf('|') + 1);
                var times = g.Select(c => c.FirstSeen).Concat(h.Select(v => Iso(v.F))).Where(t => t != DateTime.MinValue).ToList();
                var lasts = g.Select(c => c.LastSeen).Concat(h.Select(v => Iso(v.L))).Where(t => t != DateTime.MinValue).ToList();
                var row = new SiteRow
                {
                    Key = key, Device = d, Website = site, HasName = hosts.Count > 0,
                    Hosts = Join(hosts, 4),
                    Ips = Join(g.Select(c => c.RemoteIp.ToString()), 4),
                    Programs = Join(g.Select(c => c.ProcName).Concat(h.Select(v => v.B)), 6),
                    ProcUsers = Join(g.Select(c => c.ProcUser).Concat(h.Select(v => v.U)), 4),
                    LoggedOn = d.LoggedOnText,
                    Ports = Ui.PortList(g.Select(c => c.RemotePort)),
                    Open = g.Count(c => c.Active), Seen = g.Count, Pages = h.Sum(v => v.C),
                    First = times.Count > 0 ? times.Min() : DateTime.MinValue,
                    Last = lasts.Count > 0 ? lasts.Max() : DateTime.MinValue,
                    Evidence = g.Count > 0 && h.Count > 0 ? "History + connection" : h.Count > 0 ? "Browser history" : "Connection"
                };
                if (row.HasName)
                {
                    // rate on a name we trust most: a history host, else the first connection name
                    string rateHost = h.Count > 0 ? h[0].H : hosts[0];
                    row.Score = rater.Rate(rateHost);
                }
                else row.Score = new SiteScore { Score = -1, Classification = "No host name known (IP address only)", Security = "", Source = "" };
                row.Acked = acks != null && acks.Has(row.Key);
                rows.Add(row);
            }
            return rows.OrderBy(r => Array.IndexOf(BandOrder, r.Band))
                       .ThenByDescending(r => r.Score.Score)
                       .ThenByDescending(r => r.Open)
                       .ThenByDescending(r => r.Last)
                       .ToList();
        }

        private static string HostOf(Conn c, Func<Conn, string> dns, Func<Conn, string> ptr)
        {
            string h = dns(c);
            if (!string.IsNullOrEmpty(h)) return h;
            h = ptr(c);
            return string.IsNullOrEmpty(h) || h.StartsWith("(") ? "" : h;
        }

        private static string Join(IEnumerable<string> items, int max)
        {
            var list = items.Where(s => !string.IsNullOrEmpty(s)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s).ToList();
            return string.Join(", ", list.Take(max)) + (list.Count > max ? " +" + (list.Count - max) + " more" : "");
        }
    }
}

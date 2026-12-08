using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// Software-exploit warnings. CISA KEV decides WHICH vulnerabilities matter (the ones being actively
    /// exploited); NVD supplies the affected version ranges so we only warn when the INSTALLED version is
    /// actually below the fix. A fully-patched product therefore stops showing up.
    ///
    /// Flow: KEV is matched (conservatively) against a device's software to get candidate CVEs; each CVE's
    /// NVD version data is pre-fetched on a background thread and cached to /config; at render time we only
    /// read the cache and compare versions, so pages never block on the network.
    /// </summary>
    internal sealed class CveFeed
    {
        private const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        private const string NvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=";

        public volatile bool Enabled;
        public string Status = "not loaded";
        public string NvdApiKey = "";
        public DateTime LastLoaded;
        public Func<string> HttpOverride;              // test seam for KEV
        public Func<string, string> NvdOverride;       // test seam for NVD (cveId -> json)

        private readonly object _lock = new object();
        private List<Kev> _kev = new List<Kev>();
        private Dictionary<string, List<Kev>> _index = new Dictionary<string, List<Kev>>();
        private readonly Dictionary<string, List<Range>> _nvd = new Dictionary<string, List<Range>>(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastNvd = DateTime.MinValue;
        private string _cachePath;

        private static readonly HashSet<string> Generic = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "windows","office","server","edge","player","reader","framework","studio","enterprise","professional","standard",
          "update","service","manager","client","agent","suite","core","cloud","access","connect","mobile","desktop","system",
          "security","network","internet","download","viewer","browser","driver","drivers","tools","runtime","redistributable",
          "package","library","plugin","extension","platform","engine","module","services","data","application" };

        public CveFeed(bool enabled) { Enabled = enabled; }

        public int Count { get { lock (_lock) return _kev.Count; } }
        public int NvdCached { get { lock (_lock) return _nvd.Count; } }

        public enum Status2 { None, Upgrade, NoFix, Unknown }

        /// <summary>A per-software result: which actively-exploited CVE, and whether the installed version is behind.</summary>
        public sealed class Finding
        {
            public string Cve;
            public bool Ransomware;
            public Status2 State;       // Upgrade = installed below a fix; NoFix = affected, no fix listed; Unknown = can't tell
            public string FixedVersion; // set when State == Upgrade
        }

        // ---------------- KEV feed ----------------
        private sealed class KevFile { public List<KevEntry> vulnerabilities { get; set; } }
        private sealed class KevEntry
        {
            public string cveID { get; set; }
            public string vendorProject { get; set; }
            public string product { get; set; }
            public string vulnerabilityName { get; set; }
            public string shortDescription { get; set; }
            public string requiredAction { get; set; }
            public string dateAdded { get; set; }
            public string knownRansomwareCampaignUse { get; set; }
        }
        public sealed class Kev { public string Cve, Vendor, Product, Name, Action, DateAdded; public bool Ransomware; }

        public void Refresh()
        {
            if (!Enabled) return;
            LoadCache();
            try
            {
                string body = HttpOverride != null ? HttpOverride() : HttpGet(KevUrl, null);
                var file = Json.Deserialize<KevFile>(body);
                var list = new List<Kev>();
                foreach (var e in file?.vulnerabilities ?? new List<KevEntry>())
                {
                    if (string.IsNullOrWhiteSpace(e.product)) continue;
                    list.Add(new Kev { Cve = e.cveID, Vendor = e.vendorProject, Product = e.product, Name = e.vulnerabilityName,
                        Action = e.requiredAction, DateAdded = e.dateAdded,
                        Ransomware = string.Equals(e.knownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase) });
                }
                var idx = new Dictionary<string, List<Kev>>(StringComparer.OrdinalIgnoreCase);
                foreach (var k in list)
                    foreach (var w in Words(k.Product))
                    { List<Kev> l; if (!idx.TryGetValue(w, out l)) idx[w] = l = new List<Kev>(); l.Add(k); }
                lock (_lock) { _kev = list; _index = idx; LastLoaded = DateTime.Now; }
                Status = "KEV " + list.Count + " entries, NVD " + NvdCached + " cached, " + DateTime.Now.ToString("yyyy-MM-dd HH:mm");
            }
            catch (Exception ex) { Status = "KEV fetch failed: " + ex.Message; }
        }

        // ---------------- matching ----------------

        /// <summary>Product-level KEV candidates (used by the background prefetch to know which CVEs to fetch).</summary>
        public List<Kev> KevMatch(string name, string publisher)
        {
            if (string.IsNullOrWhiteSpace(name)) return _emptyKev;
            lock (_lock)
            {
                if (_kev.Count == 0) return _emptyKev;
                string nname = Norm(name), npub = Norm(publisher);
                var hits = new List<Kev>(); var seen = new HashSet<string>();
                foreach (var w in Words(name))
                {
                    List<Kev> cand; if (!_index.TryGetValue(w, out cand)) continue;
                    foreach (var k in cand)
                    {
                        if (k.Cve != null && !seen.Add(k.Cve)) continue;
                        if (Confident(nname, npub, k)) hits.Add(k);
                    }
                }
                return hits;
            }
        }

        /// <summary>Version-aware findings: only software whose installed version is actually affected.</summary>
        public List<Finding> Match(string name, string version, string publisher)
        {
            var outp = new List<Finding>();
            string nname = Norm(name);
            int[] iv = ParseVer(version);
            foreach (var k in KevMatch(name, publisher))
            {
                List<Range> ranges; bool have;
                lock (_lock) have = _nvd.TryGetValue(k.Cve, out ranges);
                if (!have) { outp.Add(new Finding { Cve = k.Cve, Ransomware = k.Ransomware, State = Status2.Unknown }); continue; }
                var rel = ranges.Where(r => ProductMatches(nname, r)).ToList();
                if (rel.Count == 0 || iv == null) { outp.Add(new Finding { Cve = k.Cve, Ransomware = k.Ransomware, State = Status2.Unknown }); continue; }

                Status2 best = Status2.None; string fix = null;
                foreach (var r in rel)
                {
                    string f; var st = Classify(iv, r, out f);
                    if (st == Status2.Upgrade) { best = Status2.Upgrade; if (f != null && (fix == null || Cmp(ParseVer(f), ParseVer(fix)) > 0)) fix = f; }
                    else if (st == Status2.NoFix && best != Status2.Upgrade) best = Status2.NoFix;
                    else if (st == Status2.Unknown && best == Status2.None) best = Status2.Unknown;
                }
                if (best == Status2.None) continue;   // installed version is outside all affected ranges => patched, drop it
                outp.Add(new Finding { Cve = k.Cve, Ransomware = k.Ransomware, State = best, FixedVersion = fix });
            }
            return outp;
        }

        private static readonly List<Kev> _emptyKev = new List<Kev>();

        private static bool Confident(string nname, string npub, Kev k)
        {
            var pwords = Words(k.Product).ToList();
            if (pwords.Count == 0) return false;
            string vend = Words(k.Vendor).FirstOrDefault();
            bool vendorHit = vend != null && vend.Length >= 3 && (Contains(nname, vend) || Contains(npub, vend));
            bool anyMatch = false, strong = false;
            foreach (var w in pwords)
            {
                if (!Contains(nname, w)) continue;
                anyMatch = true;
                if (!Generic.Contains(w) && w.Length >= 7) strong = true;
            }
            return anyMatch && (strong || vendorHit);
        }

        // ---------------- NVD version data ----------------
        private sealed class NvdResp { public List<NvdVuln> vulnerabilities { get; set; } }
        private sealed class NvdVuln { public NvdCve cve { get; set; } }
        private sealed class NvdCve { public string id { get; set; } public List<NvdConfig> configurations { get; set; } }
        private sealed class NvdConfig { public List<NvdNode> nodes { get; set; } }
        private sealed class NvdNode { public List<NvdCpe> cpeMatch { get; set; } }
        private sealed class NvdCpe
        {
            public bool vulnerable { get; set; }
            public string criteria { get; set; }
            public string versionStartIncluding { get; set; }
            public string versionStartExcluding { get; set; }
            public string versionEndIncluding { get; set; }
            public string versionEndExcluding { get; set; }
        }

        public sealed class Range
        {
            public string Vendor { get; set; }
            public string Product { get; set; }       // normalised (underscores -> spaces)
            public string Exact { get; set; }         // CPE pinned version, when not '*'
            public string StartIncl { get; set; }
            public string StartExcl { get; set; }
            public string EndIncl { get; set; }
            public string EndExcl { get; set; }
        }

        /// <summary>Fetch and cache NVD version data for the given CVEs (background, throttled). Safe to re-run.</summary>
        public void PrefetchNvd(IEnumerable<string> cveIds)
        {
            if (!Enabled) return;
            var todo = new List<string>();
            lock (_lock) foreach (var c in cveIds.Distinct()) if (!string.IsNullOrEmpty(c) && !_nvd.ContainsKey(c)) todo.Add(c);
            if (todo.Count == 0) return;
            int gapMs = string.IsNullOrEmpty(NvdApiKey) ? 6500 : 700;   // respect NVD rate limits
            bool changed = false;
            foreach (var cve in todo)
            {
                try
                {
                    string json = NvdOverride != null ? NvdOverride(cve) : ThrottledNvd(cve, gapMs);
                    var ranges = ParseNvd(json);
                    lock (_lock) _nvd[cve] = ranges;   // empty list = "fetched, no usable ranges"
                    changed = true;
                }
                catch { /* leave uncached so it retries next cycle */ }
            }
            if (changed) { SaveCache(); lock (_lock) { } Status = "KEV " + Count + " entries, NVD " + NvdCached + " cached, " + DateTime.Now.ToString("yyyy-MM-dd HH:mm"); }
        }

        private string ThrottledNvd(string cve, int gapMs)
        {
            lock (_lock)
            {
                double wait = gapMs - (DateTime.Now - _lastNvd).TotalMilliseconds;
                if (wait > 0) System.Threading.Thread.Sleep((int)wait);
                _lastNvd = DateTime.Now;
            }
            return HttpGet(NvdUrl + Uri.EscapeDataString(cve), string.IsNullOrEmpty(NvdApiKey) ? null : NvdApiKey);
        }

        private static List<Range> ParseNvd(string json)
        {
            var outp = new List<Range>();
            var resp = Json.Deserialize<NvdResp>(json);
            var v = resp?.vulnerabilities?.FirstOrDefault()?.cve;
            if (v?.configurations == null) return outp;
            foreach (var cfg in v.configurations)
                foreach (var node in cfg.nodes ?? new List<NvdNode>())
                    foreach (var m in node.cpeMatch ?? new List<NvdCpe>())
                    {
                        if (!m.vulnerable || string.IsNullOrEmpty(m.criteria)) continue;
                        var p = m.criteria.Split(':');   // cpe:2.3:a:vendor:product:version:...
                        if (p.Length < 6) continue;
                        string vendor = p[3], product = (p[4] ?? "").Replace('_', ' ');
                        string exact = (p[5] == "*" || p[5] == "-") ? null : p[5].Replace('_', ' ');
                        outp.Add(new Range
                        {
                            Vendor = vendor, Product = product, Exact = exact,
                            StartIncl = m.versionStartIncluding, StartExcl = m.versionStartExcluding,
                            EndIncl = m.versionEndIncluding, EndExcl = m.versionEndExcluding,
                        });
                    }
            return outp;
        }

        private static bool ProductMatches(string nname, Range r)
        {
            foreach (var w in Words(r.Product))
                if (!Generic.Contains(w) && w.Length >= 5 && Contains(nname, w)) return true;
            // fall back to vendor+any product word
            string vend = Words(r.Vendor).FirstOrDefault();
            if (vend != null && Contains(nname, vend))
                foreach (var w in Words(r.Product)) if (Contains(nname, w)) return true;
            return false;
        }

        private static Status2 Classify(int[] iv, Range r, out string fix)
        {
            fix = null;
            if (r.Exact != null)
            {
                int[] ev = ParseVer(r.Exact);
                if (ev == null) return Status2.Unknown;
                return Cmp(iv, ev) == 0 ? Status2.NoFix : Status2.None;
            }
            bool aboveLower = true;
            if (r.StartIncl != null) { var b = ParseVer(r.StartIncl); if (b == null) return Status2.Unknown; aboveLower = Cmp(iv, b) >= 0; }
            else if (r.StartExcl != null) { var b = ParseVer(r.StartExcl); if (b == null) return Status2.Unknown; aboveLower = Cmp(iv, b) > 0; }
            if (!aboveLower) return Status2.None;
            if (r.EndExcl != null) { var b = ParseVer(r.EndExcl); if (b == null) return Status2.Unknown; if (Cmp(iv, b) < 0) { fix = r.EndExcl; return Status2.Upgrade; } return Status2.None; }
            if (r.EndIncl != null) { var b = ParseVer(r.EndIncl); if (b == null) return Status2.Unknown; return Cmp(iv, b) <= 0 ? Status2.NoFix : Status2.None; }
            return Status2.NoFix;   // affected with no upper bound and no fix listed
        }

        // ---------------- version maths ----------------
        private static int[] ParseVer(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            var parts = new List<int>();
            foreach (var tok in s.Split(new[] { '.', '-', '_', ' ', '+', ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var digits = new string(tok.TakeWhile(char.IsDigit).ToArray());
                if (digits.Length == 0) continue;
                int n; if (int.TryParse(digits, out n)) parts.Add(n);
            }
            return parts.Count == 0 ? null : parts.ToArray();
        }
        public static int CompareVersions(string a, string b) => Cmp(ParseVer(a), ParseVer(b));
        private static int Cmp(int[] a, int[] b)
        {
            if (a == null || b == null) return 0;
            int n = Math.Max(a.Length, b.Length);
            for (int i = 0; i < n; i++)
            {
                int x = i < a.Length ? a[i] : 0, y = i < b.Length ? b[i] : 0;
                if (x != y) return x < y ? -1 : 1;
            }
            return 0;
        }

        // ---------------- persistent cache ----------------
        private void LoadCache()
        {
            if (_cachePath == null) { try { _cachePath = Path.Combine(Paths.Data, "nvd-cache.json"); } catch { _cachePath = null; } }
            if (_cachePath == null) return;
            lock (_lock) { if (_nvd.Count > 0) return; }
            try
            {
                if (!File.Exists(_cachePath)) return;
                var d = Json.Deserialize<Dictionary<string, List<Range>>>(File.ReadAllText(_cachePath));
                if (d != null) lock (_lock) foreach (var kv in d) _nvd[kv.Key] = kv.Value ?? new List<Range>();
            }
            catch { }
        }
        private void SaveCache()
        {
            if (_cachePath == null) return;
            try { Dictionary<string, List<Range>> copy; lock (_lock) copy = new Dictionary<string, List<Range>>(_nvd); File.WriteAllText(_cachePath, Json.Serialize(copy)); }
            catch { }
        }

        // ---------------- text helpers ----------------
        private static bool Contains(string hayNorm, string needleNorm)
        {
            if (string.IsNullOrEmpty(needleNorm)) return false;
            int i = hayNorm.IndexOf(needleNorm, StringComparison.Ordinal);
            while (i >= 0)
            {
                bool lok = i == 0 || hayNorm[i - 1] == ' ';
                int end = i + needleNorm.Length;
                bool rok = end == hayNorm.Length || hayNorm[end] == ' ';
                if (lok && rok) return true;
                i = hayNorm.IndexOf(needleNorm, i + 1, StringComparison.Ordinal);
            }
            return false;
        }
        private static string Norm(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length);
            foreach (var c in s) sb.Append(char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : ' ');
            return string.Join(" ", sb.ToString().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));
        }
        private static IEnumerable<string> Words(string s) =>
            Norm(s).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Where(w => w.Length >= 4).Distinct();

        private static string HttpGet(string url, string apiKey)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET"; req.Timeout = 30000;
            req.UserAgent = "NetlatticeCollector";
            req.Accept = "application/json";
            if (apiKey != null) req.Headers["apiKey"] = apiKey;
            using (var r = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }
    }
}

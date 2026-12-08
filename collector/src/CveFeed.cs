using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// CISA Known Exploited Vulnerabilities (KEV) feed. A single public JSON file listing vulnerabilities
    /// that are being actively exploited in the wild, keyed by vendor/product. We fetch it periodically and
    /// match it, conservatively, against each device's installed-software list so the operator sees which
    /// machines run software with a live, known exploit and should be patched.
    ///
    /// KEV carries no affected-version data, so a match means "this product has an actively-exploited CVE —
    /// verify it is patched", not "this exact build is vulnerable". It is advisory: every hit shows its CVE id.
    /// </summary>
    internal sealed class CveFeed
    {
        private const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

        public volatile bool Enabled;
        public string Status = "not loaded";
        public DateTime LastLoaded;
        public Func<string> HttpOverride;      // test seam: return raw KEV JSON instead of fetching

        private readonly object _lock = new object();
        private List<Kev> _kev = new List<Kev>();
        private Dictionary<string, List<Kev>> _index = new Dictionary<string, List<Kev>>();

        // Generic KEV product/vendor words that would over-match on name alone; these need vendor corroboration.
        private static readonly HashSet<string> Generic = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        { "windows","office","server","edge","player","reader","framework","studio","enterprise","professional","standard",
          "update","service","manager","client","agent","suite","core","cloud","access","connect","mobile","desktop","system",
          "security","network","internet","download","viewer","browser","driver","drivers","tools","runtime","redistributable",
          "package","library","plugin","extension","platform","engine","module","service","services","data","application" };

        public CveFeed(bool enabled) { Enabled = enabled; }

        public int Count { get { lock (_lock) return _kev.Count; } }

        // ---- KEV JSON shape (only the fields we use) ----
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

        /// <summary>One actively-exploited vulnerability, as we keep it.</summary>
        public sealed class Kev
        {
            public string Cve, Vendor, Product, Name, Desc, Action, DateAdded;
            public bool Ransomware;
        }

        /// <summary>Fetch and parse the KEV feed. Safe to call on a schedule; failures leave the last good data.</summary>
        public void Refresh()
        {
            if (!Enabled) return;
            try
            {
                string body = HttpOverride != null ? HttpOverride() : HttpGet(KevUrl);
                var file = Json.Deserialize<KevFile>(body);
                var list = new List<Kev>();
                foreach (var e in file?.vulnerabilities ?? new List<KevEntry>())
                {
                    if (string.IsNullOrWhiteSpace(e.product)) continue;
                    list.Add(new Kev
                    {
                        Cve = e.cveID, Vendor = e.vendorProject, Product = e.product,
                        Name = e.vulnerabilityName, Desc = e.shortDescription, Action = e.requiredAction,
                        DateAdded = e.dateAdded,
                        Ransomware = string.Equals(e.knownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase),
                    });
                }
                var idx = BuildIndex(list);
                lock (_lock) { _kev = list; _index = idx; LastLoaded = DateTime.Now; }
                Status = "loaded " + list.Count + " entries, " + DateTime.Now.ToString("yyyy-MM-dd HH:mm");
            }
            catch (Exception ex) { Status = "fetch failed: " + ex.Message; }
        }

        private static Dictionary<string, List<Kev>> BuildIndex(List<Kev> list)
        {
            var idx = new Dictionary<string, List<Kev>>(StringComparer.OrdinalIgnoreCase);
            foreach (var k in list)
                foreach (var w in Words(k.Product))
                {
                    List<Kev> l; if (!idx.TryGetValue(w, out l)) idx[w] = l = new List<Kev>();
                    l.Add(k);
                }
            return idx;
        }

        /// <summary>Conservatively match one installed-software item to actively-exploited vulnerabilities.</summary>
        public List<Kev> Match(string name, string publisher)
        {
            if (string.IsNullOrWhiteSpace(name)) return _empty;
            lock (_lock)
            {
                if (_kev.Count == 0) return _empty;
                string nname = Norm(name), npub = Norm(publisher);
                var hits = new List<Kev>();
                var seen = new HashSet<string>();
                foreach (var w in Words(name))
                {
                    List<Kev> cand;
                    if (!_index.TryGetValue(w, out cand)) continue;
                    foreach (var k in cand)
                    {
                        if (k.Cve != null && !seen.Add(k.Cve)) continue;
                        if (Confident(nname, npub, k)) hits.Add(k);
                    }
                }
                return hits;
            }
        }

        private static readonly List<Kev> _empty = new List<Kev>();

        // Match on the KEV product's significant words. A hit needs one of the product's words to appear in the
        // software name, and then either the KEV vendor present (in name or publisher) or a word specific enough
        // to stand alone (length >= 7 and not a generic word). Generic words only count with vendor corroboration.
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
                if (!Generic.Contains(w) && w.Length >= 7) strong = true;   // specific product word, stands alone
            }
            return anyMatch && (strong || vendorHit);
        }

        // Word-boundary-ish contains on normalised (space-delimited) strings.
        private static bool Contains(string hayNorm, string needleNorm)
        {
            if (needleNorm.Length == 0) return false;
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

        private static string HttpGet(string url)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET"; req.Timeout = 30000;
            req.UserAgent = "NetlatticeCollector";
            req.Accept = "application/json";
            using (var r = (HttpWebResponse)req.GetResponse())
            using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }
    }
}

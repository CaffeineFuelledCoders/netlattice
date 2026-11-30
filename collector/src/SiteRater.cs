using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;


namespace Netlattice
{
    /// <summary>What Cloudflare says a website is.</summary>
    internal sealed class SiteInfo
    {
        public string Domain { get; set; }
        public List<string> Categories { get; set; } = new List<string>();
        public string Source { get; set; } = "";       // "Cloudflare Radar", "Cloudflare family filter", "Not classified"
        public string Bucket { get; set; } = "";
        public string Detail { get; set; } = "";       // what the source said, e.g. "Forcepoint ThreatSeeker: weapons"
        public DateTime Checked { get; set; }
    }

    /// <summary>A site's rating after applying the (editable) rating table.</summary>
    internal struct SiteScore
    {
        public int Score;            // 1..10, or -1 when not rated (yet)
        public string Classification;
        public string Security;      // non-empty when Cloudflare lists it as a security threat
        public string Source;
        public bool Pending;
    }

    // ------------------------------------------------------------------ rating table (%APPDATA%\Netlattice\ratings.ini)

    internal sealed class RatingTable
    {
        public static readonly HashSet<string> SecurityCategories = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Command and Control & Botnet", "Compromised Domain", "Cryptomining", "Malware", "Phishing",
            "Potentially unwanted software", "Spam", "Spyware", "DNS Tunneling", "Domain Generation Algorithm",
            "Brand Embedding", "Scam", "Child Abuse"
        };

        // 1 = fine at work, 10 = definitely not. Edit ratings.ini to change these.
        private static readonly string[] Defaults =
        {
            "# --- Adult", "Pornography=10", "Nudity=10", "Adult Themes=9", "Sexuality=7", "Lingerie & Bikini=7", "Swimsuits=5", "Sex Education=4", "CIPA Filter=9",
            "# --- Violence, weapons, extremism", "Weapons=8", "Violence=8", "Militancy, Hate & Extremism=10",
            "# --- Questionable", "Drugs=9", "Hacking=8", "Questionable Activities=7", "Profanity=7", "Deceptive Ads=6", "Unreliable Information=5",
            "Gambling=8", "Dating & Relationships=6", "Alcohol=6", "Tobacco=6", "Cryptocurrency=5", "Anonymizer=8", "P2P=7", "Piracy=7",
            "# --- Security threats (also flagged separately)", "Malware=10", "Phishing=10", "Command and Control & Botnet=10", "Compromised Domain=10",
            "Cryptomining=10", "Spyware=10", "Scam=10", "Spam=8", "Potentially unwanted software=8", "DNS Tunneling=9", "Domain Generation Algorithm=9",
            "Brand Embedding=9", "Child Abuse=10", "Parked & For Sale Domains=5", "New Domains=5", "Newly Seen Domains=5",
            "# --- Time-wasters / personal use", "Gaming=5", "Video Streaming=4", "Audio Streaming=3", "Social Networks=4", "Chat=4", "Forums=4",
            "Instant Messengers=3", "Personal Blogs=3", "Photo Sharing=3", "Humor=4", "Movies=3", "Television=3", "Music=3", "Entertainment=3",
            "Cartoons & Anime=3", "Comic Books=3", "Paranormal=3", "Astrology=3", "Home Video/DVD=3", "Body Art=4", "Job Search & Careers=3",
            "Shopping=3", "Auctions & Marketplaces=3", "Coupons=3", "Ecommerce=2", "Fashion=3", "Clothing=2", "Lifestyle=2", "Hobbies & Interests=2",
            "Food & Drink=2", "Travel=2", "Vehicles=2", "Sports=2", "Real Estate=2", "Brokerage & Investing=3", "Remote Access=5",
            "File Sharing=4", "Shareware/Freeware=4", "Keep Awake Software=5", "URL Alias/Redirect=3", "Religion & Spirituality=3",
            "Politics, Advocacy, and Government-Related=3", "Advertisements=2",
            "# --- Work-safe", "Technology=1", "Information Technology=1", "Content Servers=1", "APIs=1", "Search Engines=1", "News, Portal & Search=2",
            "Translator=1", "Artificial Intelligence=2", "Business=1", "Economy & Finance=1", "Personal Finance=2", "Education=1",
            "Educational Institutions=1", "Reference=1", "Science=1", "Space & Astronomy=1", "Government/Legal=1", "Charity and Non-profit=1",
            "Health & Fitness=2", "Webmail=2", "Messaging=2", "Internet Phone & VOIP=1", "Information Security=1", "Login Screens=1",
            "Miscellaneous=2", "No Content=1", "Unreachable=1", "News & Media=2", "Magazines=2", "Weather=1", "Safe for Kids=1",
            "Professional Networking=1", "Pets=2", "Photography=2", "Parenting=2", "Home & Garden=2", "Arts=2", "Fine Art=2", "Arts & Crafts=2",
            "Radio=2", "Digital Postcards=2", "Private IP Address=1",
            "# --- Used when the family filter blocks an otherwise unclassified site", "Adult (family filter)=10"
        };

        private readonly Dictionary<string, int> _scores = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public string Path { get; }
        private DateTime _loaded = DateTime.MinValue;
        public int Unknown = 3;

        public RatingTable()
        {
            Path = System.IO.Path.Combine(Paths.Data, "ratings.ini");
            foreach (var l in Defaults) Parse(l, _scores);
            try
            {
                if (!File.Exists(Path))
                {
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path));
                    var header = new[]
                    {
                        "# Netlattice Collector website rating table",
                        "# Each line: Cloudflare category name = rating from 1 (fine at work) to 10 (definitely not).",
                        "# A site with several categories gets the highest rating. Save the file and the collector picks up changes within a few seconds.",
                        "# Category names: https://developers.cloudflare.com/cloudflare-one/traffic-policies/domain-categories/",
                        "Unknown category=3", ""
                    };
                    File.WriteAllLines(Path, header.Concat(Defaults));
                }
            }
            catch { }
            ReloadIfChanged();
        }

        private static void Parse(string line, Dictionary<string, int> into)
        {
            line = line.Trim();
            if (line.Length == 0 || line.StartsWith("#")) return;
            int eq = line.LastIndexOf('=');
            if (eq <= 0) return;
            int v;
            if (int.TryParse(line.Substring(eq + 1).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                into[line.Substring(0, eq).Trim()] = Math.Max(1, Math.Min(10, v));
        }

        public void ReloadIfChanged()
        {
            try
            {
                if (!File.Exists(Path)) return;
                var t = File.GetLastWriteTimeUtc(Path);
                if (t == _loaded) return;
                var fresh = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var l in Defaults) Parse(l, fresh);
                foreach (var l in File.ReadAllLines(Path)) Parse(l, fresh);
                _scores.Clear();
                foreach (var kv in fresh) _scores[kv.Key] = kv.Value;
                int u;
                Unknown = _scores.TryGetValue("Unknown category", out u) ? u : 3;
                _loaded = t;
            }
            catch { }
        }

        /// <summary>All category names in the table (for the Set category list).</summary>
        public List<string> Names()
        {
            return _scores.Keys.Where(k => k != "Unknown category").OrderBy(k => k).ToList();
        }

        public int ScoreOf(string category)
        {
            int v;
            return _scores.TryGetValue(category, out v) ? v : Unknown;
        }
    }

    // ------------------------------------------------------------------ rater

    /// <summary>
    /// Classifies websites by asking free sources in turn and stopping at the first that knows the site:
    /// 1 your overrides, 2 UT1 blocklists (local), 3 Cloudflare Radar, 4 VirusTotal, 5 Cloudflare domain intelligence,
    /// 6 Cloudflare family filter, 7 name hints (a guess). Results are cached.
    /// Local sources answer instantly; each online source has its own queue, pacing and quota.
    /// </summary>
    internal sealed class SiteRater : IDisposable
    {
        public const string SrcOverride = "Your override", SrcUt1 = "UT1 blocklists", SrcRadar = "Cloudflare Radar",
            SrcVt = "VirusTotal", SrcIntel = "Cloudflare domain intelligence", SrcFamily = "Cloudflare family filter",
            SrcHints = "Name hint (guess)", SrcNone = "Not classified";

        private const string RadarApi = "https://api.cloudflare.com/client/v4/radar/ranking/domain/";
        private const string VtApi = "https://www.virustotal.com/api/v3/domains/";
        private static readonly TimeSpan Fresh = TimeSpan.FromDays(7), FreshUnclassified = TimeSpan.FromDays(3);

        private readonly ConcurrentDictionary<string, SiteInfo> _cache = new ConcurrentDictionary<string, SiteInfo>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _stage = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); // domain -> stage now
        private readonly Dictionary<string, ConcurrentQueue<string>> _queues = new Dictionary<string, ConcurrentQueue<string>>();
        private readonly Dictionary<string, AutoResetEvent> _signals = new Dictionary<string, AutoResetEvent>();
        private readonly List<Thread> _threads = new List<Thread>();
        private readonly string _cachePath;
        private readonly Settings _state = new Settings("rater-state.ini");
        private volatile bool _stop, _dirty;
        private DateTime _lastSave = DateTime.MinValue;
        private DateTime _radarPause = DateTime.MinValue, _vtPause = DateTime.MinValue, _intelPause = DateTime.MinValue;
        private readonly object _quotaLock = new object();

        public readonly RatingTable Table = new RatingTable();
        public readonly Overrides Overrides = new Overrides();
        public readonly NameHints Hints = new NameHints();
        public readonly Ut1Index Ut1 = new Ut1Index();

        // configuration (set from the Configuration page)
        public volatile string Token = "";          // Cloudflare API token (Radar Read; Intel Read for source 5)
        public volatile string CfAccountId = "";
        public volatile string VtKey = "";
        public bool UseUt1 = true, UseRadar = true, UseVt = true, UseIntel = true, UseFamily = true, UseHints = true;
        public int VtDailyCap = 480, IntelMonthlyCap = 90;

        // status for display
        public volatile string RadarStatus = "No token", VtStatus = "No API key", IntelStatus = "Not set up";
        public volatile bool RadarTokenRejected, VtKeyRejected, IntelRejected;
        public int Lookups;

        /// <summary>For testing: replaces HTTP calls. (source, domain) -> (status code, body).</summary>
        public Func<string, string, Tuple<int, string>> HttpOverride;
        /// <summary>For testing: replaces the family DNS check.</summary>
        public Func<string, string> FamilyOverride;
        public bool PaceRequests = true;

        public SiteRater()
        {
            _cachePath = Path.Combine(Paths.Data, "site-ratings-cache.json");
            LoadCache();
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            foreach (var src in new[] { SrcRadar, SrcVt, SrcIntel, SrcFamily })
            {
                _queues[src] = new ConcurrentQueue<string>();
                _signals[src] = new AutoResetEvent(false);
                string s = src;
                var t = new Thread(() => Worker(s)) { IsBackground = true, Name = "Netlattice rater: " + src };
                _threads.Add(t);
                t.Start();
            }
            var house = new Thread(Housekeeping) { IsBackground = true, Name = "Netlattice rater housekeeping" };
            _threads.Add(house);
            house.Start();
        }

        // ---------------------------------------------------------------- quotas (persisted)

        public int VtUsedToday
        {
            get { lock (_quotaLock) return _state.Get("VtDay") == DateTime.UtcNow.ToString("yyyy-MM-dd") ? _state.GetInt("VtUsed", 0) : 0; }
        }

        public int IntelUsedThisMonth
        {
            get { lock (_quotaLock) return _state.Get("IntelMonth") == DateTime.UtcNow.ToString("yyyy-MM") ? _state.GetInt("IntelUsed", 0) : 0; }
        }

        private void CountVt()
        {
            lock (_quotaLock)
            {
                string day = DateTime.UtcNow.ToString("yyyy-MM-dd");
                int used = _state.Get("VtDay") == day ? _state.GetInt("VtUsed", 0) : 0;
                _state.Set("VtDay", day); _state.Set("VtUsed", (used + 1).ToString(CultureInfo.InvariantCulture)); _state.Save();
            }
        }

        private void CountIntel()
        {
            lock (_quotaLock)
            {
                string m = DateTime.UtcNow.ToString("yyyy-MM");
                int used = _state.Get("IntelMonth") == m ? _state.GetInt("IntelUsed", 0) : 0;
                _state.Set("IntelMonth", m); _state.Set("IntelUsed", (used + 1).ToString(CultureInfo.InvariantCulture)); _state.Save();
            }
        }

        private bool RadarReady => UseRadar && Token.Length > 0 && !RadarTokenRejected;
        private bool VtReady => UseVt && VtKey.Length > 0 && !VtKeyRejected && VtUsedToday < VtDailyCap;
        private bool IntelReady => UseIntel && Token.Length > 0 && CfAccountId.Length > 0 && !IntelRejected && IntelUsedThisMonth < IntelMonthlyCap;

        public void Configure(string token, string accountId, string vtKey)
        {
            bool changed = token != Token || accountId != CfAccountId || vtKey != VtKey;
            Token = (token ?? "").Trim(); CfAccountId = (accountId ?? "").Trim(); VtKey = (vtKey ?? "").Trim();
            RadarTokenRejected = VtKeyRejected = IntelRejected = false;
            _radarPause = _vtPause = _intelPause = DateTime.MinValue;
            RadarStatus = Token.Length == 0 ? "No token" : "Ready";
            VtStatus = VtKey.Length == 0 ? "No API key" : "Ready";
            IntelStatus = Token.Length == 0 || CfAccountId.Length == 0 ? "Needs token and account ID" : "Ready";
            if (changed)
                foreach (var k in _cache.Where(kv => kv.Value.Source == SrcNone || kv.Value.Source == SrcHints).Select(kv => kv.Key).ToList())
                {
                    SiteInfo d; _cache.TryRemove(k, out d);   // give unknown sites another go with the new sources
                }
            foreach (var s in _signals.Values) s.Set();
        }

        public int Rated => _cache.Count;
        public int Waiting => _stage.Count;

        public string Summary
        {
            get
            {
                var parts = new List<string>();
                parts.Add(Rated + " sites known");
                if (Waiting > 0) parts.Add(Waiting + " being checked");
                if (UseVt && VtKey.Length > 0) parts.Add("VirusTotal " + VtUsedToday + "/" + VtDailyCap + " today");
                if (UseIntel && CfAccountId.Length > 0) parts.Add("Cloudflare intel " + IntelUsedThisMonth + "/" + IntelMonthlyCap + " this month");
                return string.Join("  ·  ", parts);
            }
        }

        public void ClearCache()
        {
            _cache.Clear();
            _dirty = true;
            SaveCache();
        }

        public void SetOverride(string domain, string category)
        {
            Overrides.Set(domain, category);
            SiteInfo d; _cache.TryRemove(domain, out d);
        }

        // ---------------------------------------------------------------- rating

        /// <summary>Returns the rating for a host name, starting the lookup pipeline if needed.</summary>
        public SiteScore Rate(string host)
        {
            var none = new SiteScore { Score = -1, Classification = "", Security = "", Source = "" };
            string domain = DomainUtil.Registrable(host);
            if (domain == null) return none;

            // 1. your overrides (always checked first, never cached)
            string ov = Overrides.Get(host != null ? host.ToLowerInvariant() : null, domain);
            if (ov != null)
                return Score(new SiteInfo { Domain = domain, Categories = new List<string> { ov }, Source = SrcOverride, Checked = DateTime.Now });

            SiteInfo info;
            if (_cache.TryGetValue(domain, out info))
            {
                bool stale = DateTime.Now - info.Checked > (info.Source == SrcNone || info.Source == SrcHints ? FreshUnclassified : Fresh);
                if (stale && !_stage.ContainsKey(domain)) Start(domain, host);
                return Score(info);
            }
            string st;
            if (!_stage.TryGetValue(domain, out st)) { Start(domain, host); _stage.TryGetValue(domain, out st); }
            if (_cache.TryGetValue(domain, out info)) return Score(info);   // a local source answered straight away
            none.Pending = true;
            none.Classification = "(checking: " + (st ?? "…") + ")";
            return none;
        }

        private void Start(string domain, string host)
        {
            // 2. UT1 blocklists, local and instant
            if (UseUt1)
            {
                var r = Ut1.Lookup(host ?? domain, domain);
                if (r.Classified) { Finish(domain, SrcUt1, r); return; }
            }
            Advance(domain, SrcUt1);
        }

        private static readonly string[] Order = { SrcUt1, SrcRadar, SrcVt, SrcIntel, SrcFamily, SrcHints };

        /// <summary>Moves a domain on to the next available source after 'from'.</summary>
        private void Advance(string domain, string from)
        {
            int i = Array.IndexOf(Order, from) + 1;
            for (; i < Order.Length; i++)
            {
                string src = Order[i];
                bool ready = src == SrcRadar ? RadarReady : src == SrcVt ? VtReady : src == SrcIntel ? IntelReady
                           : src == SrcFamily ? UseFamily : src == SrcHints ? UseHints : false;
                if (!ready) continue;
                if (src == SrcHints)
                {
                    var r = Hints.Guess(domain, domain);
                    if (r.Classified) { Finish(domain, SrcHints, r); return; }
                    continue;
                }
                _stage[domain] = src;
                _queues[src].Enqueue(domain);
                _signals[src].Set();
                return;
            }
            Finish(domain, SrcNone, new SourceResult());
        }

        private void Finish(string domain, string source, SourceResult r)
        {
            var info = new SiteInfo
            {
                Domain = domain, Categories = r.Categories.ToList(), Source = source, Detail = r.Detail ?? "", Checked = DateTime.Now
            };
            _cache[domain] = info;
            string d; _stage.TryRemove(domain, out d);
            _dirty = true;
        }

        public SiteScore Score(SiteInfo info)
        {
            var s = new SiteScore { Score = -1, Classification = "", Security = "", Source = info.Source };
            if (info.Categories.Count == 0)
            {
                s.Classification = "Not classified by any source";
                return s;
            }
            int best = 0;
            foreach (var c in info.Categories) best = Math.Max(best, Table.ScoreOf(c));
            s.Score = best;
            s.Classification = string.Join(", ", info.Categories) + (info.Source == SrcHints ? " (guess)" : "");
            s.Security = string.Join(", ", info.Categories.Where(c => RatingTable.SecurityCategories.Contains(c)));
            s.Source = info.Source + (string.IsNullOrEmpty(info.Detail) ? "" : " · " + info.Detail);
            return s;
        }

        // ---------------------------------------------------------------- workers

        private void Worker(string src)
        {
            while (!_stop)
            {
                _signals[src].WaitOne(2000);
                while (!_stop)
                {
                    string domain;
                    if (!_queues[src].TryPeek(out domain)) break;

                    // the source may have become unavailable (key removed, quota used up): move everything on
                    bool ready = src == SrcRadar ? RadarReady : src == SrcVt ? VtReady : src == SrcIntel ? IntelReady : UseFamily;
                    if (!ready) { _queues[src].TryDequeue(out domain); Advance(domain, src); continue; }

                    DateTime pause = src == SrcRadar ? _radarPause : src == SrcVt ? _vtPause : src == SrcIntel ? _intelPause : DateTime.MinValue;
                    if (DateTime.Now < pause) break;   // rate-limited: wait, keep the queue

                    SourceResult r;
                    bool retry;
                    try { r = Ask(src, domain, out retry); }
                    catch (Exception ex) { r = null; retry = true; SetPause(src, 1, src + " unreachable (" + ex.Message + "), retrying in 1 minute"); }
                    if (retry) break;

                    _queues[src].TryDequeue(out domain);
                    Lookups++;
                    if (r != null && r.Classified) Finish(domain, src, r);
                    else Advance(domain, src);

                    if (PaceRequests)
                        Thread.Sleep(src == SrcVt ? 15500 : src == SrcFamily ? 100 : 400);   // VirusTotal free API: 4 per minute
                }
            }
        }

        private void SetPause(string src, double minutes, string status)
        {
            var until = DateTime.Now.AddMinutes(minutes);
            if (src == SrcRadar) { _radarPause = until; RadarStatus = status; }
            else if (src == SrcVt) { _vtPause = until; VtStatus = status; }
            else if (src == SrcIntel) { _intelPause = until; IntelStatus = status; }
        }

        private Tuple<int, string> Http(string src, string domain, string url, string authHeader, string authValue)
        {
            if (HttpOverride != null) return HttpOverride(src, domain);
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET"; req.Timeout = 20000;
            req.UserAgent = "NetlatticeCollector/2.4";
            req.Headers[authHeader] = authValue;
            try
            {
                using (var r = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                    return Tuple.Create((int)r.StatusCode, sr.ReadToEnd());
            }
            catch (WebException wex)
            {
                var r = wex.Response as HttpWebResponse;
                if (r == null) throw;
                using (r)
                using (var sr = new StreamReader(r.GetResponseStream(), Encoding.UTF8))
                    return Tuple.Create((int)r.StatusCode, sr.ReadToEnd());
            }
        }

        /// <summary>Asks one online source. retry = true means "pause and try this domain again later".</summary>
        private SourceResult Ask(string src, string domain, out bool retry)
        {
            retry = false;
            if (src == SrcFamily)
            {
                string verdict = FamilyOverride != null ? FamilyOverride(domain) : FamilyDns.Check(domain);
                var fr = new SourceResult();
                if (verdict == "malware") { fr.Categories.Add("Malware"); fr.Detail = "blocked by 1.1.1.2"; }
                else if (verdict == "adult") { fr.Categories.Add("Adult (family filter)"); fr.Detail = "blocked by 1.1.1.3"; }
                return fr;
            }

            Tuple<int, string> resp;
            if (src == SrcRadar) resp = Http(src, domain, RadarApi + Uri.EscapeDataString(domain) + "?format=json", "Authorization", "Bearer " + Token);
            else if (src == SrcVt) { resp = Http(src, domain, VtApi + Uri.EscapeDataString(domain), "x-apikey", VtKey); CountVt(); }
            else { resp = Http(src, domain, "https://api.cloudflare.com/client/v4/accounts/" + Uri.EscapeDataString(CfAccountId) + "/intel/domain?domain=" + Uri.EscapeDataString(domain), "Authorization", "Bearer " + Token); CountIntel(); }

            int code = resp.Item1;
            if (code == 401 || code == 403)
            {
                if (src == SrcRadar) { RadarTokenRejected = true; RadarStatus = "Token rejected (" + code + "): it needs Account › Radar › Read"; }
                else if (src == SrcVt) { VtKeyRejected = true; VtStatus = "API key rejected (" + code + ")"; }
                else { IntelRejected = true; IntelStatus = "Rejected (" + code + "): token needs Account › Intel › Read, and check the account ID"; }
                return null;   // not ready any more: Advance() moves this domain on
            }
            if (code == 429)
            {
                // VirusTotal also uses 429 for "daily quota used up"
                SetPause(src, src == SrcVt ? 5 : 2, src + ": rate limit reached, pausing");
                retry = true;
                return null;
            }
            if (code >= 500) { SetPause(src, 1, src + " error " + code + ", retrying shortly"); retry = true; return null; }

            if (src == SrcRadar) RadarStatus = "Working";
            else if (src == SrcVt) VtStatus = "Working";
            else IntelStatus = "Working";
            if (code != 200) return new SourceResult();   // 400/404: this source doesn't know the domain

            try
            {
                if (src == SrcVt) return VirusTotal.Parse(resp.Item2);
                if (src == SrcIntel) return CloudflareIntel.Parse(resp.Item2);
                return ParseRadar(resp.Item2);
            }
            catch { return new SourceResult(); }
        }

        private static SourceResult ParseRadar(string json)
        {
            var r = new SourceResult();
            try
            {
                using (var doc = System.Text.Json.JsonDocument.Parse(json))
                {
                    System.Text.Json.JsonElement details;
                    if (!doc.RootElement.TryGetProperty("result", out var result) || !result.TryGetProperty("details_0", out details)) return r;
                    System.Text.Json.JsonElement cats;
                    if (details.TryGetProperty("categories", out cats) && cats.ValueKind == System.Text.Json.JsonValueKind.Array)
                        foreach (var c in cats.EnumerateArray())
                        {
                            System.Text.Json.JsonElement nm;
                            if (c.TryGetProperty("name", out nm) && nm.ValueKind == System.Text.Json.JsonValueKind.String)
                            { var n = nm.GetString(); if (!r.Categories.Contains(n)) r.Categories.Add(n); }
                        }
                    System.Text.Json.JsonElement bk;
                    if (details.TryGetProperty("bucket", out bk)) r.Detail = "popularity: top " + bk.ToString();
                }
            }
            catch { }
            return r;
        }

        /// <summary>Quick checks for the Configuration page (uses one lookup of each).</summary>
        public string TestRadar()
        {
            if (Token.Length == 0) return "Enter a token first.";
            var resp = Http(SrcRadar, "google.com", RadarApi + "google.com?format=json", "Authorization", "Bearer " + Token);
            if (resp.Item1 == 200) { var r = ParseRadar(resp.Item2); return "OK: google.com = " + string.Join(", ", r.Categories); }
            return "Failed (" + resp.Item1 + "): the token needs Account › Radar › Read.";
        }

        public string TestVt()
        {
            if (VtKey.Length == 0) return "Enter an API key first.";
            var resp = Http(SrcVt, "google.com", VtApi + "google.com", "x-apikey", VtKey);
            CountVt();
            if (resp.Item1 == 200) { var r = VirusTotal.Parse(resp.Item2); return "OK: google.com = " + string.Join(", ", r.Categories); }
            return resp.Item1 == 401 || resp.Item1 == 403 ? "Failed: the API key was rejected." : "Failed (" + resp.Item1 + ").";
        }

        // ---------------------------------------------------------------- housekeeping

        private void Housekeeping()
        {
            Ut1.LoadCached();
            while (!_stop)
            {
                try
                {
                    if (UseUt1 && Ut1.NeedsUpdate && !Ut1.Busy) Ut1.Update();
                    Table.ReloadIfChanged(); Overrides.ReloadIfChanged(); Hints.ReloadIfChanged();
                    if (_dirty && (DateTime.Now - _lastSave).TotalSeconds > 20) SaveCache();
                }
                catch { }
                for (int i = 0; i < 30 && !_stop; i++) Thread.Sleep(1000);
            }
        }

        private void LoadCache()
        {
            try
            {
                if (!File.Exists(_cachePath)) return;
                var list = Json.Deserialize<List<SiteInfo>>(File.ReadAllText(_cachePath));
                foreach (var i in list ?? new List<SiteInfo>())
                {
                    if (string.IsNullOrEmpty(i.Domain) || i.Categories == null || i.Categories.Count == 0) continue;  // retry unknowns with the new sources
                    if (i.Source == "Error" || i.Source == SrcOverride) continue;
                    _cache[i.Domain] = i;
                }
            }
            catch { }
        }

        private void SaveCache()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_cachePath));
                File.WriteAllText(_cachePath, Json.Serialize(_cache.Values.ToList()));
                _dirty = false;
                _lastSave = DateTime.Now;
            }
            catch { }
        }

        public void Dispose()
        {
            _stop = true;
            foreach (var s in _signals.Values) s.Set();
            if (_dirty) SaveCache();
        }
    }

    // ------------------------------------------------------------------ helpers

    internal static class DomainUtil
    {
        // Common two-part public suffixes, so "www.bbc.co.uk" becomes "bbc.co.uk" rather than "co.uk".
        private static readonly HashSet<string> TwoPart = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "co.uk","org.uk","ac.uk","gov.uk","ltd.uk","plc.uk","me.uk","net.uk","nhs.uk","sch.uk","police.uk",
            "com.au","net.au","org.au","edu.au","gov.au","co.nz","org.nz","co.jp","ne.jp","or.jp","ac.jp",
            "com.br","com.cn","com.mx","co.in","co.za","com.sg","com.hk","com.tr","co.kr","com.tw","com.ar",
            "co.id","com.my","com.ph","com.vn","co.il","com.ua","com.pl","co.th","com.sa","com.eg","com.ng"
        };

        public static string Registrable(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || host.StartsWith("(")) return null;
            host = host.Trim().TrimEnd('.').ToLowerInvariant();
            if (host.StartsWith("…")) return null;
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return null;
            if (host.EndsWith(".local") || host.EndsWith(".lan") || host.EndsWith(".home") || host.EndsWith(".internal") || !host.Contains(".")) return null;
            var parts = host.Split('.');
            if (parts.Length <= 2) return host;
            string last2 = parts[parts.Length - 2] + "." + parts[parts.Length - 1];
            if (TwoPart.Contains(last2)) return parts[parts.Length - 3] + "." + last2;
            return last2;
        }
    }

    /// <summary>Asks Cloudflare's family resolvers whether they block a domain (0.0.0.0 answer = blocked).</summary>
    internal static class FamilyDns
    {
        public static string Check(string domain)
        {
            try
            {
                if (Blocked(domain, "1.1.1.2")) return "malware";
                if (Blocked(domain, "1.1.1.3")) return "adult";
            }
            catch { }
            return "";
        }

        private static bool Blocked(string domain, string server)
        {
            var q = BuildQuery(domain);
            using (var udp = new UdpClient())
            {
                udp.Client.ReceiveTimeout = 2500;
                udp.Connect(IPAddress.Parse(server), 53);
                udp.Send(q, q.Length);
                IPEndPoint ep = null;
                byte[] r = udp.Receive(ref ep);
                return AnswersZero(r);
            }
        }

        private static byte[] BuildQuery(string domain)
        {
            var ms = new MemoryStream();
            var rnd = new Random();
            ms.WriteByte((byte)rnd.Next(256)); ms.WriteByte((byte)rnd.Next(256));
            ms.Write(new byte[] { 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);  // recursion desired, 1 question
            foreach (var label in domain.Split('.'))
            {
                var b = Encoding.ASCII.GetBytes(label);
                ms.WriteByte((byte)b.Length); ms.Write(b, 0, b.Length);
            }
            ms.WriteByte(0);
            ms.Write(new byte[] { 0, 1, 0, 1 }, 0, 4);  // type A, class IN
            return ms.ToArray();
        }

        private static int SkipName(byte[] r, int i)
        {
            while (i < r.Length)
            {
                int len = r[i];
                if (len == 0) return i + 1;
                if ((len & 0xC0) == 0xC0) return i + 2;
                i += len + 1;
            }
            return i;
        }

        private static bool AnswersZero(byte[] r)
        {
            if (r.Length < 12) return false;
            int an = (r[6] << 8) | r[7];
            int i = SkipName(r, 12) + 4;
            for (int a = 0; a < an && i + 10 <= r.Length; a++)
            {
                i = SkipName(r, i);
                int type = (r[i] << 8) | r[i + 1];
                int rdlen = (r[i + 8] << 8) | r[i + 9];
                i += 10;
                if (type == 1 && rdlen == 4 && i + 4 <= r.Length && r[i] == 0 && r[i + 1] == 0 && r[i + 2] == 0 && r[i + 3] == 0) return true;
                i += rdlen;
            }
            return false;
        }
    }

    /// <summary>Keeps the Cloudflare token encrypted with Windows DPAPI (only this Windows user on this PC can read it).</summary>
    /// <summary>On the container, keys come from configuration (env/volume), so no OS encryption is used.</summary>
    internal static class Secret
    {
        public static string Protect(string plain) { return plain ?? ""; }
        public static string Unprotect(string stored) { return stored ?? ""; }
    }
}

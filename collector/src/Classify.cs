using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Text;


namespace Netlattice
{
    /// <summary>Result of asking one classification source about a domain.</summary>
    internal sealed class SourceResult
    {
        public List<string> Categories = new List<string>();
        public string Detail = "";
        public bool Guess;
        public bool Classified => Categories.Count > 0;
    }

    internal static class Hash64
    {
        /// <summary>FNV-1a 64-bit hash of a lower-case domain name.</summary>
        public static long Of(string s)
        {
            unchecked
            {
                ulong h = 14695981039346656037UL;
                foreach (char ch in s)
                {
                    char c = ch >= 'A' && ch <= 'Z' ? (char)(ch + 32) : ch;
                    h ^= c; h *= 1099511628211UL;
                }
                return (long)h;
            }
        }
    }

    // ------------------------------------------------------------------ 1. your overrides

    internal sealed class Overrides
    {
        private readonly Dictionary<string, string> _map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string Path { get; }
        private DateTime _loaded = DateTime.MinValue;

        public Overrides()
        {
            Path = System.IO.Path.Combine(Paths.Data, "overrides.ini");
            try
            {
                if (!File.Exists(Path))
                {
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path));
                    File.WriteAllLines(Path, new[]
                    {
                        "# Netlattice Collector: your own website categories. These always win over every other source.",
                        "# One per line: domain = category (use a category name from ratings.ini), e.g.",
                        "# recoilweb.com = Weapons",
                        "# Tip: right-click a row on the Site ratings tab and choose 'Set category...'.",
                        ""
                    });
                }
            }
            catch { }
            ReloadIfChanged();
        }

        public void ReloadIfChanged()
        {
            try
            {
                if (!File.Exists(Path)) return;
                var t = File.GetLastWriteTimeUtc(Path);
                if (t == _loaded) return;
                var fresh = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var raw in File.ReadAllLines(Path))
                {
                    string l = raw.Trim();
                    if (l.Length == 0 || l.StartsWith("#")) continue;
                    int eq = l.IndexOf('=');
                    if (eq <= 0) continue;
                    string d = l.Substring(0, eq).Trim().ToLowerInvariant(), c = l.Substring(eq + 1).Trim();
                    if (d.Length > 0 && c.Length > 0) fresh[d] = c;
                }
                _map.Clear();
                foreach (var kv in fresh) _map[kv.Key] = kv.Value;
                _loaded = t;
            }
            catch { }
        }

        public string Get(string host, string domain)
        {
            string c;
            if (host != null && _map.TryGetValue(host, out c)) return c;
            if (domain != null && _map.TryGetValue(domain, out c)) return c;
            return null;
        }

        public void Set(string domain, string category)
        {
            domain = domain.Trim().ToLowerInvariant();
            try
            {
                var lines = File.Exists(Path) ? File.ReadAllLines(Path).ToList() : new List<string>();
                lines.RemoveAll(l => { var t = l.Trim(); int eq = t.IndexOf('='); return !t.StartsWith("#") && eq > 0 && t.Substring(0, eq).Trim().Equals(domain, StringComparison.OrdinalIgnoreCase); });
                if (!string.IsNullOrEmpty(category)) lines.Add(domain + " = " + category);
                File.WriteAllLines(Path, lines);
            }
            catch { }
            if (string.IsNullOrEmpty(category)) _map.Remove(domain); else _map[domain] = category;
        }

        public int Count => _map.Count;
    }

    // ------------------------------------------------------------------ 2. UT1 blocklists (local)

    /// <summary>
    /// Université Toulouse Capitole blocklists (CC BY-SA), downloaded every few days and kept as a compact
    /// sorted hash index (about 9 bytes per domain), so millions of domains fit in modest memory.
    /// </summary>
    internal sealed class Ut1Index
    {
        public const string Url = "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz";

        // UT1 category -> rating-table category. Categories not listed here are ignored.
        public static readonly Dictionary<string, string> Map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            {"adult","Pornography"},{"mixed_adult","Adult Themes"},{"lingerie","Lingerie & Bikini"},{"sexual_education","Sex Education"},
            {"agressif","Militancy, Hate & Extremism"},{"dangerous_material","Weapons"},{"arjel","Gambling"},{"gambling","Gambling"},
            {"dating","Dating & Relationships"},{"drogue","Drugs"},{"hacking","Hacking"},{"ddos","Hacking"},{"malware","Malware"},
            {"phishing","Phishing"},{"cryptojacking","Cryptomining"},{"bitcoin","Cryptocurrency"},{"stalkerware","Spyware"},
            {"warez","Piracy"},{"dialer","Potentially unwanted software"},{"tricheur","Questionable Activities"},{"sect","Questionable Activities"},
            {"fakenews","Unreliable Information"},{"vpn","Anonymizer"},{"residential-proxies","Anonymizer"},{"remote-control","Remote Access"},
            {"games","Gaming"},{"educational_games","Education"},{"social_networks","Social Networks"},{"chat","Chat"},{"forums","Forums"},
            {"blog","Personal Blogs"},{"audio-video","Video Streaming"},{"radio","Radio"},{"press","News & Media"},{"celebrity","Entertainment"},
            {"manga","Cartoons & Anime"},{"astrology","Astrology"},{"associations_religieuses","Religion & Spirituality"},{"shopping","Shopping"},
            {"bank","Personal Finance"},{"financial","Economy & Finance"},{"jobsearch","Job Search & Careers"},{"cooking","Food & Drink"},
            {"sports","Sports"},{"webmail","Webmail"},{"translation","Translator"},{"filehosting","File Sharing"},{"download","Shareware/Freeware"},
            {"ai","Artificial Intelligence"},{"update","Information Technology"},{"cleaning","Information Technology"},
            {"webhosting","Information Technology"},{"shortener","URL Alias/Redirect"},{"mobile-phone","Technology"},
            {"marketingware","Advertisements"},{"publicite","Advertisements"}
        };

        private long[] _keys = new long[0];
        private byte[] _cats = new byte[0];
        private string[] _names = new string[0];
        private readonly string _dir, _indexPath;
        private readonly object _lock = new object();
        public DateTime Built = DateTime.MinValue;
        public volatile string Status = "Not loaded";
        public volatile bool Busy;
        public int Count => _keys.Length;

        public Ut1Index()
        {
            _dir = Path.Combine(Paths.Data, "ut1");
            _indexPath = Path.Combine(_dir, "ut1-index.bin");
        }

        public bool NeedsUpdate => Built == DateTime.MinValue || (DateTime.Now - Built).TotalDays >= 3;

        public void LoadCached()
        {
            try
            {
                if (!File.Exists(_indexPath)) { Status = "Not downloaded yet"; return; }
                using (var br = new BinaryReader(File.OpenRead(_indexPath)))
                {
                    if (br.ReadString() != "NWUT1v1") { Status = "Index needs rebuilding"; return; }
                    var built = DateTime.FromBinary(br.ReadInt64());
                    int nc = br.ReadInt32();
                    var names = new string[nc];
                    for (int i = 0; i < nc; i++) names[i] = br.ReadString();
                    int n = br.ReadInt32();
                    var keys = new long[n];
                    var raw = br.ReadBytes(n * 8);
                    Buffer.BlockCopy(raw, 0, keys, 0, raw.Length);
                    var cats = br.ReadBytes(n);
                    lock (_lock) { _keys = keys; _cats = cats; _names = names; Built = built; }
                    Status = "Loaded " + n.ToString("N0", CultureInfo.InvariantCulture) + " domains (updated " + built.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ")";
                }
            }
            catch (Exception ex) { Status = "Could not load index: " + ex.Message; }
        }

        /// <summary>Downloads the UT1 archive and rebuilds the index. Runs on a background thread.</summary>
        public void Update(Func<Stream> openOverride = null)
        {
            if (Busy) return;
            Busy = true;
            try
            {
                Directory.CreateDirectory(_dir);
                string tmp = Path.Combine(_dir, "blacklists.tar.gz.part");
                if (openOverride == null)
                {
                    Status = "Downloading UT1 blocklists (about 25 MB)…";
                    var req = (HttpWebRequest)WebRequest.Create(Url);
                    req.UserAgent = "NetlatticeCollector/2.4";
                    req.Timeout = 60000; req.ReadWriteTimeout = 120000;
                    using (var resp = req.GetResponse())
                    using (var s = resp.GetResponseStream())
                    using (var f = File.Create(tmp)) s.CopyTo(f);
                }
                Status = "Building UT1 index…";
                using (var src = openOverride != null ? openOverride() : File.OpenRead(tmp))
                    Build(src);
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
            catch (Exception ex) { Status = "UT1 update failed: " + ex.Message + (Count > 0 ? " (still using the previous list)" : ""); }
            finally { Busy = false; }
        }

        private void Build(Stream gz)
        {
            var names = new List<string>();
            var nameIdx = new Dictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
            var keys = new List<long>(6000000);
            var cats = new List<byte>(6000000);
            using (var z = new GZipStream(gz, CompressionMode.Decompress))
            {
                var header = new byte[512];
                string longName = null;
                while (ReadFull(z, header, 512))
                {
                    if (header.All(b => b == 0)) break;
                    string name = longName ?? CString(header, 0, 100);
                    longName = null;
                    string prefix = CString(header, 345, 155);
                    if (prefix.Length > 0 && Encoding.ASCII.GetString(header, 257, 5) == "ustar") name = prefix + "/" + name;
                    long size = Octal(header, 124, 12);
                    char type = (char)header[156];
                    long padded = (size + 511) / 512 * 512;

                    if (type == 'L')    // GNU long name
                    {
                        var buf = new byte[padded];
                        ReadFull(z, buf, (int)padded);
                        longName = CString(buf, 0, (int)size);
                        continue;
                    }
                    var parts = name.Split('/');
                    bool wanted = (type == '0' || type == '\0') && parts.Length >= 2 && parts[parts.Length - 1] == "domains"
                                  && Map.ContainsKey(parts[parts.Length - 2]);
                    if (!wanted) { Skip(z, padded); continue; }

                    string mapped = Map[parts[parts.Length - 2]];
                    byte ci;
                    if (!nameIdx.TryGetValue(mapped, out ci)) { ci = (byte)names.Count; names.Add(mapped); nameIdx[mapped] = ci; }
                    // stream the file line by line
                    var sb = new StringBuilder();
                    long left = size;
                    var chunk = new byte[65536];
                    while (left > 0)
                    {
                        int n = z.Read(chunk, 0, (int)Math.Min(chunk.Length, left));
                        if (n <= 0) break;
                        left -= n;
                        for (int i = 0; i < n; i++)
                        {
                            byte b = chunk[i];
                            if (b == '\n' || b == '\r')
                            {
                                if (sb.Length > 0) { AddDomain(sb.ToString(), ci, keys, cats); sb.Clear(); }
                            }
                            else sb.Append((char)b);
                        }
                    }
                    if (sb.Length > 0) AddDomain(sb.ToString(), ci, keys, cats);
                    Skip(z, padded - size);
                }
            }
            var ka = keys.ToArray(); var ca = cats.ToArray();
            keys = null; cats = null;
            Array.Sort(ka, ca);
            var built = DateTime.Now;
            lock (_lock) { _keys = ka; _cats = ca; _names = names.ToArray(); Built = built; }
            using (var bw = new BinaryWriter(File.Create(_indexPath + ".tmp")))
            {
                bw.Write("NWUT1v1"); bw.Write(built.ToBinary());
                bw.Write(names.Count); foreach (var n in names) bw.Write(n);
                bw.Write(ka.Length);
                var raw = new byte[ka.Length * 8];
                Buffer.BlockCopy(ka, 0, raw, 0, raw.Length);
                bw.Write(raw); bw.Write(ca);
            }
            if (File.Exists(_indexPath)) File.Delete(_indexPath);
            File.Move(_indexPath + ".tmp", _indexPath);
            Status = "Loaded " + ka.Length.ToString("N0", CultureInfo.InvariantCulture) + " domains (updated " + built.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ")";
        }

        private static void AddDomain(string line, byte cat, List<long> keys, List<byte> cats)
        {
            string d = line.Trim().TrimEnd('.');
            if (d.Length == 0 || d[0] == '#') return;
            keys.Add(Hash64.Of(d)); cats.Add(cat);
        }

        private static bool ReadFull(Stream s, byte[] buf, int count)
        {
            int off = 0;
            while (off < count)
            {
                int n = s.Read(buf, off, count - off);
                if (n <= 0) return false;
                off += n;
            }
            return true;
        }

        private static void Skip(Stream s, long count)
        {
            var buf = new byte[65536];
            while (count > 0)
            {
                int n = s.Read(buf, 0, (int)Math.Min(buf.Length, count));
                if (n <= 0) return;
                count -= n;
            }
        }

        private static string CString(byte[] b, int off, int len)
        {
            int end = off;
            while (end < off + len && end < b.Length && b[end] != 0) end++;
            return Encoding.UTF8.GetString(b, off, end - off);
        }

        private static long Octal(byte[] b, int off, int len)
        {
            long v = 0;
            for (int i = off; i < off + len; i++)
            {
                byte c = b[i];
                if (c >= '0' && c <= '7') v = v * 8 + (c - '0');
                else if (v > 0 || c == 0) { if (c == 0 || c == ' ') break; }
            }
            return v;
        }

        /// <summary>Looks up a host and its parent domains (down to the registrable domain).</summary>
        public SourceResult Lookup(string host, string registrable)
        {
            var r = new SourceResult();
            long[] keys; byte[] cats; string[] names;
            lock (_lock) { keys = _keys; cats = _cats; names = _names; }
            if (keys.Length == 0 || string.IsNullOrEmpty(host)) return r;
            string h = host.ToLowerInvariant().TrimEnd('.');
            while (true)
            {
                long k = Hash64.Of(h);
                int i = Array.BinarySearch(keys, k);
                if (i >= 0)
                {
                    while (i > 0 && keys[i - 1] == k) i--;
                    for (; i < keys.Length && keys[i] == k; i++)
                    {
                        string c = names[cats[i]];
                        if (!r.Categories.Contains(c)) r.Categories.Add(c);
                    }
                    r.Detail = "UT1 list match: " + h;
                    return r;
                }
                if (registrable == null || h.Length <= registrable.Length) break;
                int dot = h.IndexOf('.');
                if (dot < 0) break;
                h = h.Substring(dot + 1);
            }
            return r;
        }
    }

    // ------------------------------------------------------------------ 4. VirusTotal

    internal static class VirusTotal
    {
        /// <summary>Maps a web-filter vendor's category text to rating-table categories (first match wins per phrase).</summary>
        private static readonly string[][] Rules =
        {
            new[]{"sex education","Sex Education"}, new[]{"child abuse","Child Abuse"},
            new[]{"porn","Pornography"}, new[]{"nudity","Nudity"}, new[]{"lingerie","Lingerie & Bikini"}, new[]{"swimsuit","Swimsuits"},
            new[]{"adult","Adult Themes"}, new[]{"sex","Adult Themes"}, new[]{"erotic","Adult Themes"}, new[]{"mature","Adult Themes"},
            new[]{"weapon","Weapons"}, new[]{"firearm","Weapons"}, new[]{"gun","Weapons"}, new[]{"ammunition","Weapons"},
            new[]{"gambl","Gambling"}, new[]{"casino","Gambling"}, new[]{"betting","Gambling"}, new[]{"lotter","Gambling"},
            new[]{"marijuana","Drugs"}, new[]{"cannabis","Drugs"}, new[]{"drug","Drugs"}, new[]{"narcotic","Drugs"},
            new[]{"alcohol","Alcohol"}, new[]{"liquor","Alcohol"}, new[]{"tobacco","Tobacco"},
            new[]{"dating","Dating & Relationships"}, new[]{"personals","Dating & Relationships"},
            new[]{"phish","Phishing"}, new[]{"malware","Malware"}, new[]{"malicious","Malware"}, new[]{"infection","Malware"},
            new[]{"spyware","Spyware"}, new[]{"botnet","Command and Control & Botnet"}, new[]{"bot network","Command and Control & Botnet"},
            new[]{"command and control","Command and Control & Botnet"}, new[]{"scam","Scam"}, new[]{"fraud","Scam"},
            new[]{"spam","Spam"}, new[]{"crypto min","Cryptomining"}, new[]{"potentially unwanted","Potentially unwanted software"},
            new[]{"hack","Hacking"}, new[]{"proxy","Anonymizer"}, new[]{"anonymi","Anonymizer"}, new[]{"vpn","Anonymizer"},
            new[]{"hate","Militancy, Hate & Extremism"}, new[]{"extrem","Militancy, Hate & Extremism"}, new[]{"terror","Militancy, Hate & Extremism"},
            new[]{"racism","Militancy, Hate & Extremism"}, new[]{"violen","Violence"}, new[]{"gore","Violence"},
            new[]{"pirac","Piracy"}, new[]{"warez","Piracy"}, new[]{"peer-to-peer","P2P"}, new[]{"p2p","P2P"},
            new[]{"parked","Parked & For Sale Domains"}, new[]{"for sale","Parked & For Sale Domains"},
            new[]{"newly","Newly Seen Domains"}, new[]{"new domain","New Domains"},
            new[]{"file sharing","File Sharing"}, new[]{"file storage","File Sharing"}, new[]{"online storage","File Sharing"},
            new[]{"social net","Social Networks"}, new[]{"social media","Social Networks"},
            new[]{"game","Gaming"}, new[]{"stream","Video Streaming"}, new[]{"video","Video Streaming"}, new[]{"music","Music"},
            new[]{"audio","Audio Streaming"}, new[]{"chat","Chat"}, new[]{"instant messag","Instant Messengers"}, new[]{"forum","Forums"},
            new[]{"blog","Personal Blogs"}, new[]{"webmail","Webmail"}, new[]{"email","Webmail"}, new[]{"advertis","Advertisements"},
            new[]{"search engine","Search Engines"}, new[]{"news","News & Media"}, new[]{"media","News & Media"},
            new[]{"shopping","Shopping"}, new[]{"auction","Auctions & Marketplaces"}, new[]{"commerce","Ecommerce"},
            new[]{"job","Job Search & Careers"}, new[]{"career","Job Search & Careers"},
            new[]{"travel","Travel"}, new[]{"sport","Sports"}, new[]{"vehicle","Vehicles"}, new[]{"automotive","Vehicles"},
            new[]{"health","Health & Fitness"}, new[]{"medic","Health & Fitness"}, new[]{"religio","Religion & Spirituality"},
            new[]{"educat","Education"}, new[]{"reference","Reference"}, new[]{"science","Science"},
            new[]{"government","Government/Legal"}, new[]{"legal","Government/Legal"}, new[]{"politic","Politics, Advocacy, and Government-Related"},
            new[]{"financ","Economy & Finance"}, new[]{"bank","Personal Finance"}, new[]{"business","Business"}, new[]{"economy","Economy & Finance"},
            new[]{"real estate","Real Estate"}, new[]{"entertainment","Entertainment"}, new[]{"humor","Humor"}, new[]{"arts","Arts"},
            new[]{"hobb","Hobbies & Interests"}, new[]{"food","Food & Drink"}, new[]{"fashion","Fashion"}, new[]{"lifestyle","Lifestyle"},
            new[]{"remote access","Remote Access"}, new[]{"translat","Translator"}, new[]{"content deliver","Content Servers"},
            new[]{"cdn","Content Servers"}, new[]{"artificial intel","Artificial Intelligence"},
            new[]{"information tech","Information Technology"}, new[]{"computer","Information Technology"}, new[]{"software","Information Technology"},
            new[]{"technolog","Technology"}, new[]{"internet","Technology"}, new[]{"web hosting","Information Technology"}
        };

        public static string MapPhrase(string phrase)
        {
            string p = phrase.Trim().ToLowerInvariant();
            if (p.Length == 0) return null;
            foreach (var r in Rules) if (p.Contains(r[0])) return r[1];
            return null;
        }

        /// <summary>Parses a /api/v3/domains/{domain} response.</summary>
        public static SourceResult Parse(string json)
        {
            var r = new SourceResult();
            try
            {
                using (var doc = System.Text.Json.JsonDocument.Parse(json))
                {
                    System.Text.Json.JsonElement attrs;
                    if (!doc.RootElement.TryGetProperty("data", out var data) || !data.TryGetProperty("attributes", out attrs)) return r;
                    var details = new List<string>();
                    System.Text.Json.JsonElement cats;
                    if (attrs.TryGetProperty("categories", out cats) && cats.ValueKind == System.Text.Json.JsonValueKind.Object)
                        foreach (var kv in cats.EnumerateObject())
                        {
                            string text = kv.Value.ToString();
                            details.Add(kv.Name + ": " + text);
                            foreach (var phrase in text.Split(new[] { ",", ";", ". ", "/" }, StringSplitOptions.RemoveEmptyEntries))
                            { string m = MapPhrase(phrase); if (m != null && !r.Categories.Contains(m)) r.Categories.Add(m); }
                        }
                    int malicious = 0;
                    System.Text.Json.JsonElement stats, mal;
                    if (attrs.TryGetProperty("last_analysis_stats", out stats) && stats.TryGetProperty("malicious", out mal) && mal.ValueKind == System.Text.Json.JsonValueKind.Number)
                        malicious = mal.GetInt32();
                    if (malicious >= 3 && !r.Categories.Contains("Malware")) { r.Categories.Add("Malware"); details.Add(malicious + " security vendors flag it as malicious"); }
                    r.Detail = string.Join("; ", details.Take(4));
                }
            }
            catch { }
            return r;
        }
    }

    // ------------------------------------------------------------------ 5. Cloudflare domain intelligence

    internal static class CloudflareIntel
    {
        public static SourceResult Parse(string json)
        {
            var r = new SourceResult();
            try
            {
                using (var doc = System.Text.Json.JsonDocument.Parse(json))
                {
                    System.Text.Json.JsonElement result;
                    if (!doc.RootElement.TryGetProperty("result", out result)) return r;
                    foreach (var field in new[] { "content_categories", "inherited_content_categories", "risk_types", "inherited_risk_types" })
                    {
                        System.Text.Json.JsonElement arr;
                        if (!result.TryGetProperty(field, out arr) || arr.ValueKind != System.Text.Json.JsonValueKind.Array) continue;
                        foreach (var o in arr.EnumerateArray())
                        {
                            System.Text.Json.JsonElement nm;
                            if (o.TryGetProperty("name", out nm) && nm.ValueKind == System.Text.Json.JsonValueKind.String)
                            { var n = nm.GetString(); if (n.Length > 0 && !r.Categories.Contains(n)) r.Categories.Add(n); }
                        }
                    }
                }
            }
            catch { }
            return r;
        }
    }

    // ------------------------------------------------------------------ 7. name hints (a guess)

    internal sealed class NameHints
    {
        private readonly List<KeyValuePair<string, string>> _rules = new List<KeyValuePair<string, string>>();
        public string Path { get; }
        private DateTime _loaded = DateTime.MinValue;

        private static readonly string[] Defaults =
        {
            "# Words that hint at what a site is, used only when no other source knows it. Shown as a guess.",
            "# word = category. Words of 4+ letters match anywhere in the name (gunsandammo -> ammo);",
            "# shorter words only match a whole part of the name separated by dots or hyphens (bet-online, not alphabet).",
            "guns=Weapons", "gun=Weapons", "ammo=Weapons", "ammunition=Weapons", "firearm=Weapons", "rifle=Weapons", "pistol=Weapons",
            "shotgun=Weapons", "handgun=Weapons", "armory=Weapons", "armoury=Weapons", "tactical=Weapons", "airsoft=Weapons", "knives=Weapons",
            "casino=Gambling", "poker=Gambling", "betting=Gambling", "bet=Gambling", "slots=Gambling", "bingo=Gambling", "gamble=Gambling", "lottery=Gambling",
            "porn=Pornography", "xxx=Pornography", "sex=Adult Themes", "nude=Nudity", "nudes=Nudity", "escort=Adult Themes", "camgirl=Pornography", "hentai=Pornography",
            "cannabis=Drugs", "weed=Drugs", "vape=Drugs", "kratom=Drugs",
            "dating=Dating & Relationships", "hookup=Dating & Relationships",
            "torrent=Piracy", "warez=Piracy", "proxy=Anonymizer", "vpn=Anonymizer"
        };

        public NameHints()
        {
            Path = System.IO.Path.Combine(Paths.Data, "name-hints.ini");
            try
            {
                if (!File.Exists(Path)) { Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)); File.WriteAllLines(Path, Defaults); }
            }
            catch { }
            ReloadIfChanged();
            if (_rules.Count == 0) Parse(Defaults);
        }

        private void Parse(IEnumerable<string> lines)
        {
            _rules.Clear();
            foreach (var raw in lines)
            {
                string l = raw.Trim();
                if (l.Length == 0 || l.StartsWith("#")) continue;
                int eq = l.IndexOf('=');
                if (eq > 0) _rules.Add(new KeyValuePair<string, string>(l.Substring(0, eq).Trim().ToLowerInvariant(), l.Substring(eq + 1).Trim()));
            }
            _rules.Sort((a, b) => b.Key.Length.CompareTo(a.Key.Length));   // longest words first
        }

        public void ReloadIfChanged()
        {
            try
            {
                if (!File.Exists(Path)) return;
                var t = File.GetLastWriteTimeUtc(Path);
                if (t == _loaded) return;
                Parse(File.ReadAllLines(Path));
                _loaded = t;
            }
            catch { }
        }

        public SourceResult Guess(string host, string registrable)
        {
            var r = new SourceResult { Guess = true };
            string name = (registrable ?? host ?? "").ToLowerInvariant();
            int lastDot = name.LastIndexOf('.');
            string body = lastDot > 0 ? name.Substring(0, lastDot) : name;   // drop the TLD
            var tokens = body.Split(new[] { '.', '-', '_' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var rule in _rules)
            {
                bool hit = rule.Key.Length >= 4 ? body.Contains(rule.Key) : tokens.Contains(rule.Key);
                if (hit && !r.Categories.Contains(rule.Value)) { r.Categories.Add(rule.Value); r.Detail = "name contains \"" + rule.Key + "\""; break; }
            }
            return r;
        }
    }
}

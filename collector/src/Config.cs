using System;
using System.Globalization;

namespace Netlattice
{
    /// <summary>
    /// Container configuration, read from environment variables (the Unraid / docker-compose way), with a
    /// persisted settings file on the /config volume as a fallback. Everything has a sensible default so the
    /// container runs with no configuration at all.
    /// </summary>
    internal sealed class Config
    {
        public int IngestPort = 47800;      // where agents report in
        public int WebPort = 8080;          // the web UI
        public string Key = "";             // shared key agents must match (optional)
        public bool IncludeSelf = false;    // the container is not a workstation; don't self-monitor

        // website rating
        public string CfToken = "";
        public string CfAccount = "";
        public string VtKey = "";
        public string NvdApiKey = "";          // optional NVD API key (faster CVE version lookups)
        public bool UseUt1 = true, UseRadar = true, UseVt = true, UseIntel = true, UseFamily = true, UseHints = true;

        // syslog (optional)
        public bool SyslogEnabled = false;
        public string SyslogHost = "";
        public int SyslogPort = 514;
        public string SyslogProtocol = "udp";
        public int SyslogSiteMinRating = 6;
        public int SyslogPortsMode = 2;
        public string SyslogWatches = "";

        // Pushover (push notifications) — a destination alongside or instead of a syslog server
        public bool SyslogPushover = false;
        public string PushoverToken = "";
        public string PushoverUser = "";
        public int PushoverMinSev = 4;      // Sev.Warning: only push events this urgent or more

        public string DataDir = "/config";

        // Optional SQLite persistence (Docker/corporate mode). Blank path = in-memory only, i.e. the
        // original behaviour. When set, the collector keeps bounded aggregates in this file, which should
        // live on a mapped host volume (outside the container) so it survives container replacement.
        public string DbPath = "";
        public int RetainWebsitesDays = 90;   // 0 = keep forever
        public int RetainPortsDays = 90;      // applies to open ports and connections
        public int RetainDevicesDays = 180;   // a device gone this long is purged with its ports/conns/inventory
        public bool DbEnabled => DbPath.Trim().Length > 0;

        // Light active discovery of LAN hosts that aren't running Netlattice (reverse DNS + a gentle TCP
        // connect-scan of common ports), shown in the map's hover tooltip. On by default; your own LAN.
        public bool ProbeHosts = true;

        // Report the Docker host itself as a device by reading its /proc (mounted read-only). Off by
        // default: it needs the mount and is a deliberate "let the container see the host" choice.
        public bool MonitorSelf = false;
        public string HostProc = "/host/proc";     // where the host's /proc is mounted read-only
        public string HostSys = "/host/sys";        // where the host's /sys is mounted read-only (hardware inventory)
        public int SelfIntervalSeconds = 10;        // how often to snapshot the host
        public string SelfName = "";                // optional override for the host's displayed name
        public int MapIdleSeconds = 120;            // how long a closed/idle connection stays on the dashboard map (0 = until pruned)
        public bool CveWarn = false;                // check installed software against CISA KEV (actively-exploited vulnerabilities)

        public static Config Load()
        {
            var c = new Config();
            c.DataDir = Env("NETLATTICE_DATA", "/config");
            Paths.Data = c.DataDir;
            try { System.IO.Directory.CreateDirectory(c.DataDir); } catch { }

            c.IngestPort = EnvInt("NETLATTICE_INGEST_PORT", 47800);
            c.WebPort = EnvInt("NETLATTICE_WEB_PORT", 8080);
            c.Key = Env("NETLATTICE_KEY", "");

            c.CfToken = Env("CF_TOKEN", "");
            c.CfAccount = Env("CF_ACCOUNT_ID", "");
            c.VtKey = Env("VT_KEY", "");
            c.NvdApiKey = Env("NVD_API_KEY", "");
            c.UseUt1 = EnvBool("RATE_UT1", true);
            c.UseRadar = EnvBool("RATE_RADAR", true);
            c.UseVt = EnvBool("RATE_VIRUSTOTAL", true);
            c.UseIntel = EnvBool("RATE_CF_INTEL", true);
            c.UseFamily = EnvBool("RATE_FAMILY", true);
            c.UseHints = EnvBool("RATE_HINTS", true);

            c.SyslogEnabled = EnvBool("SYSLOG_ENABLED", false);
            c.SyslogHost = Env("SYSLOG_HOST", "");
            c.SyslogPort = EnvInt("SYSLOG_PORT", 514);
            c.SyslogProtocol = Env("SYSLOG_PROTOCOL", "udp");
            c.SyslogSiteMinRating = EnvInt("SYSLOG_SITE_MIN_RATING", 6);
            c.SyslogPortsMode = EnvInt("SYSLOG_PORTS_MODE", 2);
            c.SyslogWatches = Env("SYSLOG_PORT_WATCHES", "");
            c.SyslogPushover = EnvBool("PUSHOVER_ENABLED", false);
            c.PushoverToken = Env("PUSHOVER_TOKEN", "");
            c.PushoverUser = Env("PUSHOVER_USER", "");
            c.PushoverMinSev = EnvInt("PUSHOVER_MIN_SEVERITY", 4);

            c.DbPath = Env("NETLATTICE_DB_PATH", "");
            c.RetainWebsitesDays = EnvInt("RETAIN_WEBSITES_DAYS", 90);
            c.RetainPortsDays = EnvInt("RETAIN_PORTS_DAYS", 90);
            c.RetainDevicesDays = EnvInt("RETAIN_DEVICES_DAYS", 180);
            c.ProbeHosts = EnvInt("PROBE_LAN_HOSTS", 1) != 0;
            c.MonitorSelf = EnvInt("MONITOR_SELF", 0) != 0;
            c.HostProc = Env("NETLATTICE_HOST_PROC", "/host/proc");
            c.HostSys = Env("NETLATTICE_HOST_SYS", "/host/sys");
            c.SelfIntervalSeconds = EnvInt("MONITOR_SELF_INTERVAL", 10);
            c.SelfName = Env("NETLATTICE_SELF_NAME", "");
            c.MapIdleSeconds = EnvInt("MAP_IDLE_SECONDS", 120);
            c.CveWarn = EnvInt("CVE_WARN", 0) != 0;

            // Anything saved from the web Settings page overrides the environment defaults,
            // so changes made in the browser persist across restarts.
            c.OverlaySaved();
            return c;
        }

        private const string File = "webconfig.ini";

        /// <summary>True once the user has saved settings from the web UI at least once.</summary>
        public bool Saved;

        private void OverlaySaved()
        {
            var s = new Settings(File);
            if (s.Get("_saved") != "1") return;
            Saved = true;
            Key = s.Get("Key", Key);
            CfToken = s.Get("CfToken", CfToken);
            CfAccount = s.Get("CfAccount", CfAccount);
            VtKey = s.Get("VtKey", VtKey);
            NvdApiKey = s.Get("NvdApiKey", NvdApiKey);
            UseUt1 = Bool(s.Get("UseUt1"), UseUt1);
            UseRadar = Bool(s.Get("UseRadar"), UseRadar);
            UseVt = Bool(s.Get("UseVt"), UseVt);
            UseIntel = Bool(s.Get("UseIntel"), UseIntel);
            UseFamily = Bool(s.Get("UseFamily"), UseFamily);
            UseHints = Bool(s.Get("UseHints"), UseHints);
            SyslogEnabled = Bool(s.Get("SyslogEnabled"), SyslogEnabled);
            SyslogHost = s.Get("SyslogHost", SyslogHost);
            SyslogPort = s.GetInt("SyslogPort", SyslogPort);
            SyslogProtocol = s.Get("SyslogProtocol", SyslogProtocol);
            SyslogSiteMinRating = s.GetInt("SyslogSiteMinRating", SyslogSiteMinRating);
            SyslogPortsMode = s.GetInt("SyslogPortsMode", SyslogPortsMode);
            SyslogWatches = s.Get("SyslogWatches", SyslogWatches);
            SyslogPushover = Bool(s.Get("Pushover"), SyslogPushover);
            PushoverToken = s.Get("PushoverToken", PushoverToken);
            PushoverUser = s.Get("PushoverUser", PushoverUser);
            PushoverMinSev = s.GetInt("PushoverMinSev", PushoverMinSev);
            DbPath = s.Get("DbPath", DbPath);
            RetainWebsitesDays = s.GetInt("RetainWebsitesDays", RetainWebsitesDays);
            RetainPortsDays = s.GetInt("RetainPortsDays", RetainPortsDays);
            RetainDevicesDays = s.GetInt("RetainDevicesDays", RetainDevicesDays);
            ProbeHosts = s.GetInt("ProbeHosts", ProbeHosts ? 1 : 0) != 0;
            MonitorSelf = s.GetInt("MonitorSelf", MonitorSelf ? 1 : 0) != 0;
            MapIdleSeconds = s.GetInt("MapIdleSeconds", MapIdleSeconds);
            CveWarn = s.GetInt("CveWarn", CveWarn ? 1 : 0) != 0;
        }

        /// <summary>Persist the web-editable settings to the /config volume.</summary>
        public void Save()
        {
            var s = new Settings(File);
            s.Set("_saved", "1");
            s.Set("Key", Key);
            s.Set("CfToken", CfToken);
            s.Set("CfAccount", CfAccount);
            s.Set("VtKey", VtKey);
            s.Set("NvdApiKey", NvdApiKey);
            s.Set("UseUt1", UseUt1 ? "1" : "0");
            s.Set("UseRadar", UseRadar ? "1" : "0");
            s.Set("UseVt", UseVt ? "1" : "0");
            s.Set("UseIntel", UseIntel ? "1" : "0");
            s.Set("UseFamily", UseFamily ? "1" : "0");
            s.Set("UseHints", UseHints ? "1" : "0");
            s.Set("SyslogEnabled", SyslogEnabled ? "1" : "0");
            s.Set("SyslogHost", SyslogHost);
            s.Set("SyslogPort", SyslogPort.ToString(CultureInfo.InvariantCulture));
            s.Set("SyslogProtocol", SyslogProtocol);
            s.Set("SyslogSiteMinRating", SyslogSiteMinRating.ToString(CultureInfo.InvariantCulture));
            s.Set("SyslogPortsMode", SyslogPortsMode.ToString(CultureInfo.InvariantCulture));
            s.Set("SyslogWatches", SyslogWatches);
            s.Set("Pushover", SyslogPushover ? "1" : "0");
            s.Set("PushoverToken", PushoverToken);
            s.Set("PushoverUser", PushoverUser);
            s.Set("PushoverMinSev", PushoverMinSev.ToString(CultureInfo.InvariantCulture));
            s.Set("DbPath", DbPath);
            s.Set("RetainWebsitesDays", RetainWebsitesDays.ToString(CultureInfo.InvariantCulture));
            s.Set("RetainPortsDays", RetainPortsDays.ToString(CultureInfo.InvariantCulture));
            s.Set("RetainDevicesDays", RetainDevicesDays.ToString(CultureInfo.InvariantCulture));
            s.Set("ProbeHosts", ProbeHosts ? "1" : "0");
            s.Set("MonitorSelf", MonitorSelf ? "1" : "0");
            s.Set("MapIdleSeconds", MapIdleSeconds.ToString());
            s.Set("CveWarn", CveWarn ? "1" : "0");
            Saved = true;
            s.Save();
        }

        private static bool Bool(string v, bool def)
        {
            v = (v ?? "").Trim().ToLowerInvariant();
            if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
            if (v == "0" || v == "false" || v == "no" || v == "off") return false;
            return def;
        }

        public SyslogConfig ToSyslog()
        {
            bool pushValid = SyslogPushover && PushoverToken.Trim().Length > 0 && PushoverUser.Trim().Length > 0;
            return new SyslogConfig
            {
                Enabled = SyslogEnabled && (SyslogHost.Trim().Length > 0 || pushValid),
                Host = SyslogHost,
                Port = SyslogPort,
                Protocol = SyslogProtocol.Equals("tcp", StringComparison.OrdinalIgnoreCase) ? Netlattice.SyslogProtocol.Tcp : Netlattice.SyslogProtocol.Udp,
                SiteMinRating = Math.Max(1, Math.Min(10, SyslogSiteMinRating)),
                PortsMode = SyslogPortsMode,
                Watches = SyslogConfig.ParseWatches(SyslogWatches),
                Pushover = SyslogPushover,
                PushoverToken = PushoverToken,
                PushoverUser = PushoverUser,
                PushoverMinSeverity = (Sev)PushoverMinSev,
            };
        }

        private static string Env(string name, string def)
        {
            string v = Environment.GetEnvironmentVariable(name);
            return string.IsNullOrEmpty(v) ? def : v;
        }
        private static int EnvInt(string name, int def)
        {
            int v;
            return int.TryParse(Env(name, ""), NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : def;
        }
        private static bool EnvBool(string name, bool def)
        {
            string v = Env(name, "").Trim().ToLowerInvariant();
            if (v == "1" || v == "true" || v == "yes" || v == "on") return true;
            if (v == "0" || v == "false" || v == "no" || v == "off") return false;
            return def;
        }
    }
}

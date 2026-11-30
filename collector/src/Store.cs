using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace Netlattice
{
    /// <summary>
    /// The persistent store (SQLite) used by the Docker collector in "corporate" mode. It keeps bounded
    /// aggregates — one row per (user, website), (device, port) and (device, remote endpoint) — with a
    /// visit/open/connect counter and first/last-seen, rather than a growing event log. The in-memory Fleet
    /// is still the live layer; Flush() folds the current snapshot into these aggregates on a cadence, and
    /// Prune() ages rows out by last-seen using per-type retention. When no DB path is configured the
    /// collector runs exactly as before, in memory only.
    /// </summary>
    /// <summary>A mutable reference to the active Store, shared by the web server and the main loop so the
    /// database can be enabled or disabled live (when the path is saved in the UI) without a restart.</summary>
    internal sealed class StoreHolder
    {
        public Store Store;
    }

    internal sealed class Store : IDisposable
    {
        public const int SchemaVersion = 1;
        private readonly Db _db;
        public string Path => _db.Path;

        public Store(string path)
        {
            _db = new Db(path);
            CreateSchema();
        }

        private void CreateSchema()
        {
            _db.Exec(@"
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, name TEXT, last_ip TEXT, os TEXT, app TEXT,
  last_user TEXT, last_logon TEXT, shares_history INTEGER,
  first_seen TEXT, last_seen TEXT);
CREATE TABLE IF NOT EXISTS web_visits(
  user TEXT, site TEXT, visits INTEGER, rating INTEGER, class TEXT, security TEXT,
  last_device TEXT, first_seen TEXT, last_seen TEXT, PRIMARY KEY(user, site));
CREATE TABLE IF NOT EXISTS ports(
  device TEXT, port INTEGER, proto TEXT, process TEXT, service TEXT, risky INTEGER,
  opens INTEGER, currently_open INTEGER, first_seen TEXT, last_seen TEXT,
  PRIMARY KEY(device, port, proto));
CREATE TABLE IF NOT EXISTS conns(
  device TEXT, site TEXT, host TEXT, remote_port INTEGER, service TEXT, process TEXT, puser TEXT,
  sessions INTEGER, active INTEGER, first_seen TEXT, last_seen TEXT,
  PRIMARY KEY(device, site, remote_port));
CREATE TABLE IF NOT EXISTS inventory(
  device TEXT PRIMARY KEY, name TEXT, manufacturer TEXT, model TEXT, serial TEXT, chassis TEXT,
  cpu TEXT, cores INTEGER, ram_mb INTEGER, disks TEXT, gpu TEXT,
  os_caption TEXT, os_build TEXT, os_release TEXT, os_arch TEXT,
  hotfix_count INTEGER, last_patch TEXT, bios TEXT, antivirus TEXT, secure_boot TEXT, tpm TEXT,
  mac TEXT, ip TEXT, logged_on TEXT, collected_at TEXT, collected_by TEXT, software_json TEXT);
CREATE TABLE IF NOT EXISTS alert_state(k TEXT PRIMARY KEY, first_alerted TEXT, last_alerted TEXT, cnt INTEGER);
CREATE INDEX IF NOT EXISTS ix_web_site ON web_visits(site);
CREATE INDEX IF NOT EXISTS ix_web_last ON web_visits(last_seen);
CREATE INDEX IF NOT EXISTS ix_ports_dev ON ports(device);
CREATE INDEX IF NOT EXISTS ix_conns_dev ON conns(device);
CREATE INDEX IF NOT EXISTS ix_dev_logon ON devices(last_logon);");
            _db.Run("INSERT INTO meta(k,v) VALUES('schema',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", SchemaVersion.ToString());
        }

        private static string Iso(DateTime d) => d == DateTime.MinValue ? null : d.ToUniversalTime().ToString("o");

        // ---------------------------------------------------------------- flush
        public void Flush(Fleet fleet, SiteRater rater, Dictionary<string, Device> owners,
                          Func<Conn, string> dns, Func<Conn, string> ptr)
        {
            string now = DateTime.UtcNow.ToString("o");
            // Website rows are built exactly like the live "Website ratings" report — from network
            // connections AND browser history (includeClosed:true folds history in) — so the database view
            // matches the report. A site seen only as a connection (e.g. an app, not the browser) is
            // captured too. Built outside the transaction because it resolves DNS and rates sites.
            List<SiteRow> siteRows;
            try { siteRows = SiteGroups.Build(fleet, rater, owners, dns, ptr, true, null); }
            catch { siteRows = new List<SiteRow>(); }
            _db.Transaction(() =>
            {
                foreach (var d in fleet.Devices.Values)
                {
                    FlushDevice(d, now);
                    FlushPorts(d, now);
                    FlushConns(d, owners, dns, ptr, now);
                    FlushInventory(d);
                }
                FlushSiteRows(siteRows, now);
            });
        }

        /// <summary>Upsert the report's site rows into web_visits, keyed by (user, website). The user is the
        /// logged-in person (so a site a SYSTEM service reached is still attributed to who was at the PC),
        /// falling back to the program owner, then the device. Rating/classification are only overwritten
        /// once a real rating is known, so an async "pending" result never clobbers a good one.</summary>
        private void FlushSiteRows(List<SiteRow> rows, string now)
        {
            foreach (var row in rows)
            {
                if (string.IsNullOrEmpty(row.Website)) continue;
                string user = !string.IsNullOrEmpty(row.LoggedOn) ? row.LoggedOn
                            : !string.IsNullOrEmpty(row.ProcUsers) ? row.ProcUsers
                            : (row.Device != null ? row.Device.Name : "");
                string device = row.Device != null ? row.Device.Name : "";
                long count = Math.Max(1, row.Pages + row.Seen);
                string first = row.First == DateTime.MinValue ? now : row.First.ToUniversalTime().ToString("o");
                string last = row.Last == DateTime.MinValue ? now : row.Last.ToUniversalTime().ToString("o");
                int rating = row.Score.Score;
                string cls = row.Score.Classification;
                string sec = row.Score.Security;
                _db.Run(@"INSERT INTO web_visits(user,site,visits,rating,class,security,last_device,first_seen,last_seen)
VALUES(?,?,?,?,?,?,?,?,?)
ON CONFLICT(user,site) DO UPDATE SET
 visits=MAX(web_visits.visits, excluded.visits),
 rating=CASE WHEN excluded.rating>=1 THEN excluded.rating ELSE web_visits.rating END,
 class=CASE WHEN excluded.rating>=1 THEN excluded.class ELSE web_visits.class END,
 security=CASE WHEN excluded.rating>=1 THEN excluded.security ELSE web_visits.security END,
 last_device=excluded.last_device, first_seen=MIN(web_visits.first_seen, excluded.first_seen), last_seen=MAX(web_visits.last_seen, excluded.last_seen)",
                    user, row.Website, count, (long)rating, cls, sec, device, first, last);
            }
        }

        private void FlushDevice(Device d, string now)
        {
            string user = d.LoggedOnText ?? "";
            // bump last_logon only when the logged-on user is present and has changed
            string prevUser = _db.Query("SELECT last_user FROM devices WHERE id=?", d.Id).Select(r => r[0]).FirstOrDefault();
            bool logonChanged = user.Length > 0 && !string.Equals(user, prevUser, StringComparison.OrdinalIgnoreCase);
            _db.Run(@"INSERT INTO devices(id,name,last_ip,os,app,last_user,last_logon,shares_history,first_seen,last_seen)
VALUES(?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET name=excluded.name,last_ip=excluded.last_ip,os=excluded.os,app=excluded.app,
 last_user=CASE WHEN excluded.last_user<>'' THEN excluded.last_user ELSE devices.last_user END,
 last_logon=CASE WHEN ? THEN excluded.last_logon ELSE devices.last_logon END,
 shares_history=excluded.shares_history,last_seen=excluded.last_seen",
                d.Id, d.Name, d.MainIp, d.Os, d.App, user, logonChanged ? now : null, d.SharesHistory ? 1 : 0, now, now,
                logonChanged);
        }

        private void FlushPorts(Device d, string now)
        {
            var open = d.Conns.Values.Where(c => c.Active && c.IsListening && !IPAddress.IsLoopback(c.LocalIp)).ToList();
            var keys = new List<string>();
            foreach (var c in open)
            {
                keys.Add(c.LocalPort + "/" + c.Proto);
                _db.Run(@"INSERT INTO ports(device,port,proto,process,service,risky,opens,currently_open,first_seen,last_seen)
VALUES(?,?,?,?,?,?,1,1,?,?)
ON CONFLICT(device,port,proto) DO UPDATE SET process=excluded.process,service=excluded.service,risky=excluded.risky,
 opens=opens + (CASE WHEN currently_open=0 THEN 1 ELSE 0 END), currently_open=1, last_seen=excluded.last_seen",
                    d.Id, (long)c.LocalPort, c.Proto, c.ProcName, Resolver.Service(c.LocalPort),
                    Ui.RiskyPorts.Contains(c.LocalPort) ? 1 : 0, now, now);
            }
            // mark ports that were open but no longer are
            if (keys.Count == 0)
                _db.Run("UPDATE ports SET currently_open=0 WHERE device=? AND currently_open=1", d.Id);
            else
            {
                string placeholders = string.Join(",", keys.Select(_ => "?"));
                var args = new List<object> { d.Id }; args.AddRange(keys);
                _db.Run("UPDATE ports SET currently_open=0 WHERE device=? AND currently_open=1 AND (port||'/'||proto) NOT IN (" + placeholders + ")", args.ToArray());
            }
        }

        private void FlushConns(Device d, Dictionary<string, Device> owners, Func<Conn, string> dns, Func<Conn, string> ptr, string now)
        {
            var remote = d.Conns.Values.Where(c => c.HasRemote && !c.IsListening && !c.IsUdp).ToList();
            // group by (site, remote port) so repeated ephemeral connections collapse to one row
            var groups = new Dictionary<string, List<Conn>>();
            foreach (var c in remote)
            {
                string host = !string.IsNullOrEmpty(dns(c)) ? dns(c) : ptr(c);
                string site = DomainUtil.Registrable(host) ?? c.RemoteIp.ToString();
                string key = site + "|" + c.RemotePort;
                if (!groups.TryGetValue(key, out var g)) { g = new List<Conn>(); groups[key] = g; }
                g.Add(c);
            }
            var activeKeys = new List<string>();
            foreach (var kv in groups)
            {
                var g = kv.Value; var c0 = g[0];
                bool active = g.Any(c => c.Active);
                string host = !string.IsNullOrEmpty(dns(c0)) ? dns(c0) : ptr(c0);
                string site = DomainUtil.Registrable(host) ?? c0.RemoteIp.ToString();
                if (active) activeKeys.Add(site + "|" + c0.RemotePort);
                _db.Run(@"INSERT INTO conns(device,site,host,remote_port,service,process,puser,sessions,active,first_seen,last_seen)
VALUES(?,?,?,?,?,?,?,1,?,?,?)
ON CONFLICT(device,site,remote_port) DO UPDATE SET host=excluded.host,service=excluded.service,process=excluded.process,puser=excluded.puser,
 sessions=sessions + (CASE WHEN active=0 AND excluded.active=1 THEN 1 ELSE 0 END),
 active=excluded.active, last_seen=excluded.last_seen",
                    d.Id, site, host ?? "", (long)c0.RemotePort, Resolver.Service(c0.RemotePort), c0.ProcName, c0.ProcUser,
                    active ? 1 : 0, now, now);
            }
            if (activeKeys.Count == 0)
                _db.Run("UPDATE conns SET active=0 WHERE device=? AND active=1", d.Id);
            else
            {
                string ph = string.Join(",", activeKeys.Select(_ => "?"));
                var args = new List<object> { d.Id }; args.AddRange(activeKeys);
                _db.Run("UPDATE conns SET active=0 WHERE device=? AND active=1 AND (site||'|'||remote_port) NOT IN (" + ph + ")", args.ToArray());
            }
        }

        private void FlushInventory(Device d)
        {
            var i = d.Inventory;
            if (i == null) return;
            string sw = Json.Serialize(i.Software ?? new List<WireSoftware>());
            string mac = i.Nics != null ? string.Join("; ", i.Nics.Where(n => !string.IsNullOrEmpty(n.Mac)).Select(n => n.Mac)) : "";
            string ip = i.Nics != null ? string.Join("; ", i.Nics.Where(n => !string.IsNullOrEmpty(n.Ips)).Select(n => n.Ips)) : "";
            _db.Run(@"INSERT INTO inventory(device,name,manufacturer,model,serial,chassis,cpu,cores,ram_mb,disks,gpu,
 os_caption,os_build,os_release,os_arch,hotfix_count,last_patch,bios,antivirus,secure_boot,tpm,mac,ip,logged_on,collected_at,collected_by,software_json)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(device) DO UPDATE SET name=excluded.name,manufacturer=excluded.manufacturer,model=excluded.model,serial=excluded.serial,
 chassis=excluded.chassis,cpu=excluded.cpu,cores=excluded.cores,ram_mb=excluded.ram_mb,disks=excluded.disks,gpu=excluded.gpu,
 os_caption=excluded.os_caption,os_build=excluded.os_build,os_release=excluded.os_release,os_arch=excluded.os_arch,
 hotfix_count=excluded.hotfix_count,last_patch=excluded.last_patch,bios=excluded.bios,antivirus=excluded.antivirus,
 secure_boot=excluded.secure_boot,tpm=excluded.tpm,mac=excluded.mac,ip=excluded.ip,logged_on=excluded.logged_on,
 collected_at=excluded.collected_at,collected_by=excluded.collected_by,software_json=excluded.software_json",
                d.Id, i.Name, i.Manufacturer, i.Model, i.Serial, i.Chassis, i.Cpu, (long)i.Cores, (long)i.RamMB, i.Disks, i.Gpu,
                i.OsCaption, i.OsBuild, i.OsRelease, i.OsArch, (long)i.HotfixCount, i.LastPatch, i.BiosVersion, i.Antivirus,
                i.SecureBoot, i.TpmVersion, mac, ip, i.LoggedOn, i.CollectedAt, i.CollectedBy, sw);
        }

        // ---------------------------------------------------------------- prune
        /// <summary>Ages out rows by last-seen using per-type retention (days). 0 = keep forever.</summary>
        public int Prune(int webDays, int portDays, int deviceDays)
        {
            int n = 0;
            if (webDays > 0) n += _db.Run("DELETE FROM web_visits WHERE last_seen < ?", Cutoff(webDays));
            if (portDays > 0)
            {
                n += _db.Run("DELETE FROM ports WHERE last_seen < ?", Cutoff(portDays));
                n += _db.Run("DELETE FROM conns WHERE last_seen < ?", Cutoff(portDays));
            }
            if (deviceDays > 0)
            {
                string cut = Cutoff(deviceDays);
                // remove dependent rows for devices gone longer than the window, then the devices
                _db.Run("DELETE FROM ports WHERE device IN (SELECT id FROM devices WHERE last_seen < ?)", cut);
                _db.Run("DELETE FROM conns WHERE device IN (SELECT id FROM devices WHERE last_seen < ?)", cut);
                _db.Run("DELETE FROM inventory WHERE device IN (SELECT id FROM devices WHERE last_seen < ?)", cut);
                n += _db.Run("DELETE FROM devices WHERE last_seen < ?", cut);
            }
            _db.Run("DELETE FROM alert_state WHERE last_alerted < ?", Cutoff(Math.Max(1, webDays)));
            if (n > 0) { try { _db.Exec("PRAGMA incremental_vacuum;"); } catch { } }
            return n;
        }

        private static string Cutoff(int days) => DateTime.UtcNow.AddDays(-days).ToString("o");

        // ---------------------------------------------------------------- durable alert dedup
        /// <summary>Returns true the first time a key is seen (and records it); false thereafter within the window.</summary>
        public bool AlertOnce(string key)
        {
            string now = DateTime.UtcNow.ToString("o");
            int changed = _db.Run("INSERT INTO alert_state(k,first_alerted,last_alerted,cnt) VALUES(?,?,?,1) ON CONFLICT(k) DO UPDATE SET last_alerted=excluded.last_alerted, cnt=cnt+1", key, now, now);
            // changed is always 1 (insert or update); detect "new" by whether cnt is 1
            return _db.Scalar("SELECT cnt FROM alert_state WHERE k=?", key) == 1;
        }

        // ---------------------------------------------------------------- queries (for the web views)
        public List<string[]> DevicesRecent(int limit) =>
            _db.Query("SELECT id,name,last_ip,last_user,last_logon,app,shares_history,last_seen FROM devices ORDER BY COALESCE(last_logon, last_seen) DESC LIMIT ?", (long)limit);

        public List<string[]> DeviceSearch(string term) =>
            _db.Query("SELECT id,name,last_ip,last_user,last_logon,app,shares_history,last_seen FROM devices WHERE name LIKE ? OR id LIKE ? OR last_ip LIKE ? OR last_user LIKE ? ORDER BY name LIMIT 200", Like(term), Like(term), Like(term), Like(term));

        public List<string[]> WebByUser(string user) =>
            _db.Query("SELECT site,visits,rating,class,security,last_device,first_seen,last_seen FROM web_visits WHERE user LIKE ? ORDER BY rating DESC, visits DESC LIMIT 500", Like(user));

        // Default site listing (no search term): the most notable sites across all users, worst-rated first.
        public List<string[]> TopSites(int limit) =>
            _db.Query("SELECT user,site,visits,rating,class,security,last_device,first_seen,last_seen FROM web_visits ORDER BY rating DESC, visits DESC, last_seen DESC LIMIT ?", (long)limit);

        public long WebCount() => _db.Scalar("SELECT COUNT(*) FROM web_visits");

        /// <summary>Delete a device and everything keyed to it (ports, connections, inventory). Website visit
        /// rows are keyed by user, not device, so they are left in place.</summary>
        public int ForgetDevice(string id)
        {
            int n = 0;
            _db.Transaction(() =>
            {
                _db.Run("DELETE FROM ports WHERE device=?", id);
                _db.Run("DELETE FROM conns WHERE device=?", id);
                _db.Run("DELETE FROM inventory WHERE device=?", id);
                n = _db.Run("DELETE FROM devices WHERE id=?", id);
            });
            return n;
        }

        public List<string[]> WebBySite(string site) =>
            _db.Query("SELECT user,visits,rating,class,security,last_device,first_seen,last_seen FROM web_visits WHERE site LIKE ? ORDER BY visits DESC LIMIT 500", Like(site));

        public List<string[]> ConnsByDevice(string device) =>
            _db.Query("SELECT site,host,remote_port,service,process,puser,sessions,active,first_seen,last_seen FROM conns WHERE device=? ORDER BY active DESC, last_seen DESC LIMIT 1000", device);

        public List<string[]> PortsByDevice(string device) =>
            _db.Query("SELECT port,proto,service,process,risky,opens,currently_open,first_seen,last_seen FROM ports WHERE device=? ORDER BY currently_open DESC, port LIMIT 1000", device);

        public string[] InventoryByDevice(string device)
        {
            var r = _db.Query("SELECT device,name,manufacturer,model,serial,chassis,cpu,cores,ram_mb,disks,gpu,os_caption,os_build,os_release,os_arch,hotfix_count,last_patch,bios,antivirus,secure_boot,tpm,mac,ip,logged_on,collected_at,collected_by,software_json FROM inventory WHERE device=?", device);
            return r.Count > 0 ? r[0] : null;
        }

        public List<string[]> DeviceIdsByName(string term) =>
            _db.Query("SELECT id,name FROM devices WHERE name LIKE ? OR id LIKE ? ORDER BY name LIMIT 50", Like(term), Like(term));

        public List<string[]> AllInventoryForCmdb() =>
            _db.Query("SELECT device,name,manufacturer,model,serial,chassis,cpu,cores,ram_mb,disks,gpu,os_caption,os_build,os_release,os_arch,hotfix_count,last_patch,bios,antivirus,secure_boot,tpm,mac,ip,logged_on,collected_at,collected_by,software_json FROM inventory ORDER BY name");

        public Dictionary<string, long> Counts()
        {
            return new Dictionary<string, long>
            {
                ["devices"] = _db.Scalar("SELECT COUNT(*) FROM devices"),
                ["websites"] = _db.Scalar("SELECT COUNT(*) FROM web_visits"),
                ["unsafe"] = _db.Scalar("SELECT COUNT(*) FROM web_visits WHERE rating>=8"),
                ["ports"] = _db.Scalar("SELECT COUNT(*) FROM ports"),
                ["conns"] = _db.Scalar("SELECT COUNT(*) FROM conns"),
            };
        }

        private static string Like(string term) => "%" + (term ?? "").Replace("%", "").Replace("_", "") + "%";

        public void Dispose() => _db.Dispose();
    }
}

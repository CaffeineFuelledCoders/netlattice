using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// Writes the collected device inventories as flat CSV files ready to import into a CMDB:
    ///   cmdb-devices.csv    one row per machine (the asset / configuration item)
    ///   cmdb-software.csv   one row per installed application per machine
    ///   cmdb-hotfixes.csv   one row per installed update (KB) per machine
    /// A timestamped subfolder keeps each export together. Returns the folder written to.
    /// </summary>
    internal static class CmdbExport
    {
        public static string Write(Fleet fleet, string baseFolder)
        {
            string stamp = DateTime.Now.ToString("yyyy-MM-dd_HHmm", CultureInfo.InvariantCulture);
            string dir = Path.Combine(baseFolder, "CMDB export " + stamp);
            Directory.CreateDirectory(dir);

            var devices = fleet.Devices.Values
                .Where(d => d.HasInventory)
                .OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            WriteDevices(Path.Combine(dir, "cmdb-devices.csv"), devices);
            WriteSoftware(Path.Combine(dir, "cmdb-software.csv"), devices);
            WriteHotfixes(Path.Combine(dir, "cmdb-hotfixes.csv"), devices);
            return dir;
        }

        public static int DeviceCount(Fleet fleet) { return fleet.Devices.Values.Count(d => d.HasInventory); }

        private static void WriteDevices(string path, List<Device> devices)
        {
            var sb = new StringBuilder();
            string[] cols =
            {
                "DeviceName","FQDN","Domain","Manufacturer","Model","SerialNumber","AssetTag","Chassis",
                "CPU","Cores","Threads","RAM_GB","Disk_Total_GB","Disk_Free_GB","Disks","GPU",
                "OS","OS_Version","OS_Release","OS_Build_Patch","Architecture","Installed_On","Last_Boot",
                "BIOS_Version","BIOS_Date","Antivirus","Secure_Boot","TPM",
                "MAC_Addresses","IP_Addresses","Logged_In_User","Time_Zone",
                "Software_Count","Hotfix_Count","Last_Patch","Inventory_Collected",
                "Agent_Type","First_Seen","Last_Report","Online"
            };
            sb.AppendLine(string.Join(",", cols.Select(Csv)));
            foreach (var d in devices)
            {
                var i = d.Inventory;
                string macs = string.Join("; ", i.Nics.Select(n => n.Mac).Where(m => !string.IsNullOrEmpty(m)));
                string ips = string.Join("; ", i.Nics.Select(n => n.Ips).Where(x => !string.IsNullOrEmpty(x)));
                if (ips.Length == 0) ips = string.Join("; ", d.Ips);
                sb.AppendLine(string.Join(",", new[]
                {
                    i.Name, i.Fqdn, i.Domain, i.Manufacturer, i.Model, i.Serial, i.AssetTag, i.Chassis,
                    i.Cpu, S(i.Cores), S(i.Threads), i.RamMB > 0 ? S((i.RamMB + 512) / 1024) : "", S(i.DiskTotalGB), S(i.DiskFreeGB), i.Disks, i.Gpu,
                    i.OsCaption, i.OsVersion, i.OsRelease, i.OsBuild, i.OsArch, i.InstalledOn, i.LastBoot,
                    i.BiosVersion, i.BiosDate, i.Antivirus, i.SecureBoot, i.TpmVersion,
                    macs, ips, i.LoggedOn, i.TimeZone,
                    S(i.Software.Count), S(i.HotfixCount), i.LastPatch, LocalIso(i.CollectedAt),
                    d.App, Ui.TD(d.FirstSeen), Ui.TD(d.LastReport), d.Online ? "Yes" : "No"
                }.Select(Csv)));
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
        }

        private static void WriteSoftware(string path, List<Device> devices)
        {
            var sb = new StringBuilder();
            sb.AppendLine("DeviceName,Software,Version,Publisher,Install_Date");
            foreach (var d in devices)
                foreach (var s in d.Inventory.Software)
                    sb.AppendLine(string.Join(",", new[] { d.Name, s.N, s.V, s.P, s.D }.Select(Csv)));
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
        }

        private static void WriteHotfixes(string path, List<Device> devices)
        {
            var sb = new StringBuilder();
            sb.AppendLine("DeviceName,KB,Last_Patch_Date");
            foreach (var d in devices)
                foreach (var kb in d.Inventory.Hotfixes)
                    sb.AppendLine(string.Join(",", new[] { d.Name, kb, d.Inventory.LastPatch }.Select(Csv)));
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
        }

        private static string S(long n) { return n > 0 ? n.ToString(CultureInfo.InvariantCulture) : ""; }

        private static string LocalIso(string utcIso)
        {
            DateTime d;
            return DateTime.TryParse(utcIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out d)
                ? Ui.TD(d.ToLocalTime()) : "";
        }

        private static string Csv(string s)
        {
            s = s ?? "";
            return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        }
    }
}

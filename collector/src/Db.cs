using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace Netlattice
{
    /// <summary>
    /// A small, dependency-free SQLite wrapper. It P/Invokes the system libsqlite3 directly rather than
    /// pulling a NuGet driver, so the container build stays dependency-free (the image just installs
    /// libsqlite3-0). Single-connection, guarded by a lock — all access on the collector's own threads.
    /// </summary>
    internal sealed class Db : IDisposable
    {
        private const string Lib = "sqlite3";
        private readonly IntPtr _db;
        private readonly object _lock = new object();
        public string Path { get; }

        // The slim runtime image installs libsqlite3-0, which provides only the versioned SONAME
        // (libsqlite3.so.0) — not the bare libsqlite3.so symlink that the -dev package adds. The default
        // DllImport("sqlite3") probe does not try the versioned name, so we resolve it ourselves and try the
        // candidates in order. This also makes it portable across distros without the dev package.
        static Db()
        {
            NativeLibrary.SetDllImportResolver(typeof(Db).Assembly, (name, asm, searchPath) =>
            {
                if (name != Lib) return IntPtr.Zero;
                foreach (var cand in new[] { "libsqlite3.so.0", "libsqlite3.so", "sqlite3", "libsqlite3", "sqlite3.dll" })
                    if (NativeLibrary.TryLoad(cand, out IntPtr h)) return h;
                return IntPtr.Zero;
            });
        }

        // ---- P/Invoke surface (UTF-8 text) ----------------------------------
        private const int SQLITE_OK = 0, SQLITE_ROW = 100, SQLITE_DONE = 101;
        private const int SQLITE_OPEN_READWRITE = 0x02, SQLITE_OPEN_CREATE = 0x04;
        private static readonly IntPtr Transient = new IntPtr(-1);

        [DllImport(Lib, EntryPoint = "sqlite3_open_v2")]
        private static extern int Open(byte[] filename, out IntPtr db, int flags, IntPtr vfs);
        [DllImport(Lib, EntryPoint = "sqlite3_close_v2")]
        private static extern int Close(IntPtr db);
        [DllImport(Lib, EntryPoint = "sqlite3_prepare_v2")]
        private static extern int Prepare(IntPtr db, byte[] sql, int n, out IntPtr stmt, out IntPtr tail);
        [DllImport(Lib, EntryPoint = "sqlite3_step")]
        private static extern int Step(IntPtr stmt);
        [DllImport(Lib, EntryPoint = "sqlite3_reset")]
        private static extern int Reset(IntPtr stmt);
        [DllImport(Lib, EntryPoint = "sqlite3_finalize")]
        private static extern int Finalize(IntPtr stmt);
        [DllImport(Lib, EntryPoint = "sqlite3_bind_text")]
        private static extern int BindText(IntPtr stmt, int i, byte[] val, int n, IntPtr free);
        [DllImport(Lib, EntryPoint = "sqlite3_bind_int64")]
        private static extern int BindInt64(IntPtr stmt, int i, long val);
        [DllImport(Lib, EntryPoint = "sqlite3_bind_null")]
        private static extern int BindNull(IntPtr stmt, int i);
        [DllImport(Lib, EntryPoint = "sqlite3_column_count")]
        private static extern int ColumnCount(IntPtr stmt);
        [DllImport(Lib, EntryPoint = "sqlite3_column_type")]
        private static extern int ColumnType(IntPtr stmt, int i);
        [DllImport(Lib, EntryPoint = "sqlite3_column_int64")]
        private static extern long ColumnInt64(IntPtr stmt, int i);
        [DllImport(Lib, EntryPoint = "sqlite3_column_text")]
        private static extern IntPtr ColumnText(IntPtr stmt, int i);
        [DllImport(Lib, EntryPoint = "sqlite3_column_bytes")]
        private static extern int ColumnBytes(IntPtr stmt, int i);
        [DllImport(Lib, EntryPoint = "sqlite3_errmsg")]
        private static extern IntPtr ErrMsg(IntPtr db);
        [DllImport(Lib, EntryPoint = "sqlite3_changes")]
        private static extern int Changes(IntPtr db);

        public Db(string path)
        {
            Path = path;
            int rc = Open(Utf8(path), out _db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, IntPtr.Zero);
            if (rc != SQLITE_OK) throw new Exception("sqlite open failed (" + rc + ") for " + path);
            Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        }

        /// <summary>Runs one or more ';'-separated statements with no parameters and no result.
        /// (Only used for schema/PRAGMA SQL defined in this project, which contains no ';' inside literals.)</summary>
        public void Exec(string sql)
        {
            lock (_lock)
            {
                foreach (var part in sql.Split(';'))
                {
                    string s = part.Trim();
                    if (s.Length == 0) continue;
                    if (Prepare(_db, Utf8(s), -1, out IntPtr stmt, out _) != SQLITE_OK) throw Err("prepare");
                    if (stmt == IntPtr.Zero) continue;
                    int rc = Step(stmt);
                    Finalize(stmt);
                    if (rc != SQLITE_DONE && rc != SQLITE_ROW) throw Err("exec");
                }
            }
        }

        /// <summary>Runs a parameterised non-query (INSERT/UPDATE/DELETE). Returns rows changed.</summary>
        public int Run(string sql, params object[] args)
        {
            lock (_lock)
            {
                IntPtr stmt = PrepareOne(sql);
                try { Bind(stmt, args); if (Step(stmt) != SQLITE_DONE) throw Err("run"); return Changes(_db); }
                finally { Finalize(stmt); }
            }
        }

        /// <summary>Runs a query and returns each row as a string?[] (nulls preserved, numbers as strings).</summary>
        public List<string[]> Query(string sql, params object[] args)
        {
            lock (_lock)
            {
                var rows = new List<string[]>();
                IntPtr stmt = PrepareOne(sql);
                try
                {
                    Bind(stmt, args);
                    int cols = ColumnCount(stmt);
                    while (Step(stmt) == SQLITE_ROW)
                    {
                        var r = new string[cols];
                        for (int i = 0; i < cols; i++) r[i] = ColText(stmt, i);
                        rows.Add(r);
                    }
                    return rows;
                }
                finally { Finalize(stmt); }
            }
        }

        /// <summary>Scalar helper: first column of first row as long (0 if none).</summary>
        public long Scalar(string sql, params object[] args)
        {
            var rows = Query(sql, args);
            if (rows.Count == 0 || rows[0].Length == 0 || rows[0][0] == null) return 0;
            long.TryParse(rows[0][0], out long v); return v;
        }

        public void Transaction(Action body)
        {
            lock (_lock)
            {
                Exec("BEGIN IMMEDIATE;");
                try { body(); Exec("COMMIT;"); }
                catch { try { Exec("ROLLBACK;"); } catch { } throw; }
            }
        }

        // ---- internals ------------------------------------------------------
        private IntPtr PrepareOne(string sql)
        {
            if (Prepare(_db, Utf8(sql), -1, out IntPtr stmt, out _) != SQLITE_OK) throw Err("prepare");
            if (stmt == IntPtr.Zero) throw new Exception("sqlite prepared empty statement: " + sql);
            return stmt;
        }

        private static void Bind(IntPtr stmt, object[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                object a = args[i];
                int p = i + 1;
                if (a == null) BindNull(stmt, p);
                else if (a is long l) BindInt64(stmt, p, l);
                else if (a is int n) BindInt64(stmt, p, n);
                else if (a is bool b) BindInt64(stmt, p, b ? 1 : 0);
                else { var bytes = Utf8((a is DateTime dt) ? dt.ToString("o") : a.ToString()); BindText(stmt, p, bytes, bytes.Length - 1, Transient); }
            }
        }

        private static string ColText(IntPtr stmt, int i)
        {
            if (ColumnType(stmt, i) == 5) return null; // SQLITE_NULL
            IntPtr p = ColumnText(stmt, i);
            if (p == IntPtr.Zero) return null;
            int len = ColumnBytes(stmt, i);
            if (len == 0) return "";
            var buf = new byte[len];
            Marshal.Copy(p, buf, 0, len);
            return Encoding.UTF8.GetString(buf);
        }

        private Exception Err(string what)
        {
            IntPtr p = ErrMsg(_db);
            string msg = p == IntPtr.Zero ? "" : Marshal.PtrToStringAnsi(p);
            return new Exception("sqlite " + what + " error: " + msg);
        }

        private static byte[] Utf8(string s) { var b = Encoding.UTF8.GetBytes(s ?? ""); var z = new byte[b.Length + 1]; Array.Copy(b, z, b.Length); return z; }

        public void Dispose() { lock (_lock) { try { Close(_db); } catch { } } }
    }
}

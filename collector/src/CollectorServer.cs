using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Netlattice
{
    /// <summary>Accepts reports from Netlattice agents: one JSON line per TCP connection, answers "OK" or "ERR reason".</summary>
    internal sealed class CollectorServer : IDisposable
    {
        private const int MaxReportBytes = 32 * 1024 * 1024;
        private TcpListener _listener;
        private Thread _thread;
        private volatile bool _stop;

        public readonly ConcurrentQueue<Tuple<Report, string>> Incoming = new ConcurrentQueue<Tuple<Report, string>>();
        public int Port { get; private set; }
        public string Key { get; set; } = "";
        public int Accepted, Rejected;
        // device ids we already hold inventory for, and ids to (re)collect on next check-in
        public readonly ConcurrentDictionary<string, byte> HaveInventory = new ConcurrentDictionary<string, byte>();
        public readonly ConcurrentDictionary<string, byte> WantInventory = new ConcurrentDictionary<string, byte>();
        public bool AutoInventory = true;   // request inventory the first time a device is seen
        public volatile string LastError = "";
        public volatile string LastRejectReason = "";

        public void Start(int port)
        {
            Port = port;
            try
            {
                _listener = new TcpListener(IPAddress.IPv6Any, port);
                _listener.Server.DualMode = true;   // accept IPv4 and IPv6
                _listener.Start();
            }
            catch (Exception)
            {
                _listener = new TcpListener(IPAddress.Any, port);
                _listener.Start();
            }
            _stop = false;
            _thread = new Thread(AcceptLoop) { IsBackground = true, Name = "Netlattice collector listener" };
            _thread.Start();
        }

        private void AcceptLoop()
        {
            while (!_stop)
            {
                TcpClient client;
                try { client = _listener.AcceptTcpClient(); }
                catch (Exception ex) { if (!_stop) LastError = ex.Message; break; }
                ThreadPool.QueueUserWorkItem(_ => Handle(client));
            }
        }

        private void Handle(TcpClient client)
        {
            string source = "";
            try
            {
                using (client)
                {
                    client.ReceiveTimeout = 15000; client.SendTimeout = 15000;
                    var ep = client.Client.RemoteEndPoint as IPEndPoint;
                    if (ep != null)
                    {
                        var ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
                        source = ip.ToString();
                    }
                    using (var stream = client.GetStream())
                    {
                        string line = ReadLine(stream);
                        string reply;
                        if (line == null) reply = "ERR empty or oversized report";
                        else
                        {
                            Report r = null;
                            try { r = Json.Deserialize<Report>(line); } catch { }
                            if (r == null) reply = "ERR not a Netlattice report";
                            else if (r.V != Report.ProtocolVersion) reply = "ERR protocol version " + r.V + " not supported (collector expects " + Report.ProtocolVersion + ")";
                            else if ((Key ?? "").Length > 0 && !string.Equals(Key, r.Key ?? "", StringComparison.Ordinal)) reply = "ERR wrong key";
                            else
                            {
                                r.Key = "";
                                Incoming.Enqueue(Tuple.Create(r, source));
                                Interlocked.Increment(ref Accepted);
                                reply = OkReply(r);
                            }
                        }
                        if (!reply.StartsWith("OK"))
                        {
                            Interlocked.Increment(ref Rejected);
                            LastRejectReason = source + ": " + reply.Substring(4);
                        }
                        var bytes = Encoding.UTF8.GetBytes(reply + "\n");
                        stream.Write(bytes, 0, bytes.Length);
                    }
                }
            }
            catch (Exception ex)
            {
                LastError = (source.Length > 0 ? source + ": " : "") + ex.Message;
            }
        }

        /// <summary>Decides the reply: ask for inventory when we don't have it yet, or a refresh was requested.</summary>
        private string OkReply(Report r)
        {
            string id = string.IsNullOrEmpty(r.Id) ? ("host:" + (r.Host ?? "")) : r.Id;
            if (r.Inventory != null) { HaveInventory[id] = 0; byte b; WantInventory.TryRemove(id, out b); return "OK"; }
            bool forced = WantInventory.ContainsKey(id);
            bool firstTime = AutoInventory && !HaveInventory.ContainsKey(id);
            return (forced || firstTime) ? "OK inventory" : "OK";
        }

        private static string ReadLine(Stream s)
        {
            var ms = new MemoryStream();
            var buf = new byte[65536];
            while (true)
            {
                int n = s.Read(buf, 0, buf.Length);
                if (n <= 0) break;
                int nl = Array.IndexOf(buf, (byte)'\n', 0, n);
                if (nl >= 0) { ms.Write(buf, 0, nl); break; }
                ms.Write(buf, 0, n);
                if (ms.Length > MaxReportBytes) return null;
            }
            if (ms.Length == 0) return null;
            return Encoding.UTF8.GetString(ms.ToArray());
        }

        public void Dispose()
        {
            _stop = true;
            try { _listener?.Stop(); } catch { }
        }
    }
}

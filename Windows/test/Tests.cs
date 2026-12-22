// Self-checks for the Windows port. Run via test\run-tests.ps1 (needs Java + the Android sources for the interop part).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using LocalNote;

static class Tests
{
    static int fails;
    static string java, work;

    static void Check(bool ok, string what) { Console.WriteLine((ok ? "PASS " : "FAIL ") + what); if (!ok) fails++; }
    static byte[] Unhex(string s) { var b = new byte[s.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(2 * i, 2), 16); return b; }
    static string Sha(byte[] b) { using (var h = SHA256.Create()) return Rand.Hex(h.ComputeHash(b)).Substring(0, 16); }

    static string Java(params string[] args)
    {
        var psi = new ProcessStartInfo("java", java + " app.privatenotes.Interop " + string.Join(" ", args.Select(a => "\"" + a + "\"")))
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, CreateNoWindow = true };
        psi.EnvironmentVariables["JAVA_TOOL_OPTIONS"] = "-Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8";
        using (var p = Process.Start(psi)) { p.ErrorDataReceived += (s, e) => { }; p.BeginErrorReadLine(); string o = p.StandardOutput.ReadToEnd(); p.WaitForExit(); return o.Replace("\r\n", "\n").TrimEnd('\n'); }
    }

    static int Main(string[] a)
    {
        java = "-cp \"" + a[0] + "\\classes;" + a[0] + "\\json.jar\"";
        string samples = a[1];
        work = Path.Combine(Path.GetTempPath(), "pn-test-" + Rand.Hex(Rand.Bytes(4)));
        Directory.CreateDirectory(work);
        try
        {
            Argon();
            TransferInterop();
            ImporterParity(samples);
        ImporterHostile();
            ExporterParity();
            MediaClean();
            VaultLifecycle();
            Hardening080();
            Padding();
            Protection();
            Hardening(); // last: the process stays hardened afterwards
        }
        catch (Exception e) { Console.WriteLine("FAIL crashed: " + e); fails++; }
        finally { try { Directory.Delete(work, true); } catch { } }
        Console.WriteLine(fails == 0 ? "ALL PASSED" : fails + " FAILED");
        return fails;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern IntPtr LoadLibrary(string path);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool FreeLibrary(IntPtr h);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool GetProcessMitigationPolicy(IntPtr p, int policy, out int flags, int size);

    static void Hardening()
    {
        // Two copies of this (unsigned) test exe, standing in for a planted or injected DLL. Separate files, so the second isn't a cached mapping.
        string self = System.Reflection.Assembly.GetEntryAssembly().Location, control = Path.Combine(work, "control.dll"), planted = Path.Combine(work, "planted.dll");
        File.Copy(self, control); File.Copy(self, planted);
        IntPtr c = LoadLibrary(control);
        Check(c != IntPtr.Zero, "Hardening control: before it, an unsigned DLL loads");
        if (c != IntPtr.Zero) FreeLibrary(c);
        Check(AppGuard.HardenProcess(), "Hardening: Windows accepted 'Microsoft-signed DLLs only' and 'no legacy injection points'");
        IntPtr p = LoadLibrary(planted); int err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
        Check(p == IntPtr.Zero && err == 577, "Hardening: an unsigned DLL is now refused (ERROR_INVALID_IMAGE_HASH)");
        Check(LoadLibrary(Path.Combine(Environment.SystemDirectory, "msimg32.dll")) != IntPtr.Zero, "Hardening: Windows' own (Microsoft-signed) DLLs still load");
        int img, font, hnd; IntPtr me = Process.GetCurrentProcess().Handle;
        Check(GetProcessMitigationPolicy(me, 10, out img, 4) && (img & 7) == 7, "Hardening: no DLLs from network shares or low-integrity files, System32 first");
        Check(GetProcessMitigationPolicy(me, 9, out font, 4) && (font & 1) == 1, "Hardening: only system fonts load");
        Check(GetProcessMitigationPolicy(me, 3, out hnd, 4) && (hnd & 3) == 3, "Hardening: strict handle checks on");

        // F40: a thread is opened by id with suspend + get/set registers (what thread hijacking needs) until it's shielded.
        var started = new ManualResetEvent(false); var stop = new ManualResetEvent(false); int tid = 0;
        var t = new Thread(() => { tid = GetCurrentThreadId(); started.Set(); stop.WaitOne(); }); t.Start(); started.WaitOne();
        IntPtr before = OpenThread(0x1A, false, tid);
        Check(before != IntPtr.Zero, "Thread shield control: an unshielded thread opens with suspend and register rights");
        if (before != IntPtr.Zero) CloseHandle(before);
        Check(AppGuard.ShieldThread(tid), "Thread shield: applied");
        IntPtr after = OpenThread(0x1A, false, tid), wait = OpenThread(0x100000 | 0x800, false, tid);
        Check(after == IntPtr.Zero && wait != IntPtr.Zero, "Thread shield: now refused (even to this process by id); waiting on it still works");
        if (after != IntPtr.Zero) CloseHandle(after);
        if (wait != IntPtr.Zero) CloseHandle(wait);
        // F42: a thread that starts in plain memory instead of a loaded module, as injected code does. Created suspended and never run.
        Check(Process.GetCurrentProcess().Threads.Cast<ProcessThread>().All(x => !Watchdog.StartsOutsideModules((IntPtr)(-1), x.Id)), "Injected thread check: every normal thread of this process passes");
        IntPtr page = VirtualAlloc(IntPtr.Zero, (IntPtr)4096, 0x3000, 4 /* read/write, not executable */); int odd;
        IntPtr susp = CreateThread(IntPtr.Zero, IntPtr.Zero, page, IntPtr.Zero, 4 /* CREATE_SUSPENDED */, out odd);
        Check(susp != IntPtr.Zero && Watchdog.StartsOutsideModules((IntPtr)(-1), odd), "Injected thread check: a thread starting outside every module is caught");
        AppGuard.ShieldThread(odd);
        Check(Watchdog.StartsOutsideModules((IntPtr)(-1), odd), "Injected thread check: still works on a shielded thread");
        TerminateThread(susp, 0); CloseHandle(susp);
        stop.Set(); t.Join();
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr at, IntPtr size, int type, int protect);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern IntPtr CreateThread(IntPtr sec, IntPtr stack, IntPtr start, IntPtr arg, int flags, out int tid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool TerminateThread(IntPtr h, int code);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern int GetCurrentThreadId();
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern IntPtr OpenThread(int access, bool inherit, int tid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static void Padding()
    {
        var json = Encoding.UTF8.GetBytes("{\"v\":1,\"notes\":[{\"title\":\"Hi\",\"html\":\"<div>x</div>\"}]}");
        var padded = Vault.PadBody(json);
        Check(padded.Length % 4096 == 0 && padded.Length > json.Length, "Body padding: padded up to a 4 KiB multiple");
        Check(Rand.Hex(Vault.Unpad(padded)) == Rand.Hex(json), "Body padding: unpadding restores the exact JSON");
        Check(Vault.PadBody(Encoding.UTF8.GetBytes(new string('a', 5000))).Length == 8192, "Body padding: 5000 bytes become 8192");
        Check(!Program.ProfilerPresent(), "Profiler check: none set in the test environment");
        Environment.SetEnvironmentVariable("COR_PROFILER", "{test-clsid}");
        try { Check(Program.ProfilerPresent(), "Profiler check: COR_PROFILER is detected"); }
        finally { Environment.SetEnvironmentVariable("COR_PROFILER", null); }
    }

    static void Argon()
    {
        // RFC 9106 section 5.3 test vector (Argon2id, with secret and associated data).
        var tag = Argon2.Hash(Enumerable.Repeat((byte)1, 32).ToArray(), Enumerable.Repeat((byte)2, 16).ToArray(),
            Enumerable.Repeat((byte)3, 8).ToArray(), Enumerable.Repeat((byte)4, 12).ToArray(), 3, 32, 4, 32);
        Check(Rand.Hex(tag) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", "Argon2id matches the RFC 9106 test vector");
        string pw = Rand.Hex(Encoding.UTF8.GetBytes("0123456789")), salt = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        var sw = Stopwatch.StartNew();
        string mine = Rand.Hex(Argon2.Hash(Unhex(pw), Unhex(salt), 3, 65536, 4, 32));
        long ms = sw.ElapsedMilliseconds;
        Check(mine == Java("argon", pw, salt, "3", "65536", "4"), "Argon2id with the app's real settings (64 MiB, t=3, p=4) matches the Android code (" + ms + " ms)");
    }

    sealed class Sink : Transfer.ISink
    {
        public string M, D, L; public readonly List<string> Img = new List<string>();
        public void Meta(string j) { M = j; } public void Data(string j) { D = j; } public void Log(string j) { L = j; }
        public void Image(string id, byte[] b) { Img.Add(id + " " + b.Length + " " + Sha(b)); }
        public readonly List<string> Clips = new List<string>(); public void Media(string id, byte[] b) { Clips.Add(id + " " + Sha(b)); }
    }

    static void TransferInterop()
    {
        string fromAndroid = Path.Combine(work, "android.pnt");
        Java("writepnt", fromAndroid, "2468013579");
        var s = new Sink();
        using (var f = File.OpenRead(fromAndroid)) Transfer.Read(f, "2468013579", s);
        Check(s.D != null && s.D.Contains("From Android ✓") && s.D.Contains("héllo"), "Android → Windows: notes read from an Android-made transfer file");
        Check(s.M.Contains("Galaxy test") && s.L.Contains("Unlocked"), "Android → Windows: device info and activity log come across");
        Check(s.Img.Count == 2 && s.Img[1].StartsWith("ffeeddccbbaa9988 3145851 "), "Android → Windows: both images, including a 3 MB one spanning several chunks");
        bool wrong = false;
        try { using (var f = File.OpenRead(fromAndroid)) Transfer.Read(f, "1111111111", new Sink()); } catch (Transfer.WrongPin) { wrong = true; }
        Check(wrong, "Android → Windows: a wrong PIN is reported as a wrong PIN");
        var bytes = File.ReadAllBytes(fromAndroid);
        File.WriteAllBytes(fromAndroid + ".cut", bytes.Take(bytes.Length - 100).ToArray());
        bool cut = false;
        try { using (var f = File.OpenRead(fromAndroid + ".cut")) Transfer.Read(f, "2468013579", new Sink()); } catch (IOException e) { cut = !(e is Transfer.WrongPin); }
        Check(cut, "A cut-off transfer file is detected");

        string fromWindows = Path.Combine(work, "windows.pnt");
        var big = new byte[2 * 1024 * 1024 + 5]; new Random(3).NextBytes(big);
        var imgs = new Dictionary<string, byte[]> { { "0123456789abcdef", Encoding.UTF8.GetBytes("png-ish") }, { "fedcba7305918264", big } };
        using (var f = File.Create(fromWindows))
            Transfer.Write(f, "1357924680", Vault.ARGON, "{\"device\":\"PC · Windows 10\",\"theme\":\"light\"}", "{\"v\":1,\"notes\":[{\"title\":\"From Windows ✓\"}]}", "[]", imgs.Keys.ToList(), id => imgs[id]);
        string got = Java("readpnt", fromWindows, "1357924680");
        Check(got.Contains("data {\"v\":1,\"notes\":[{\"title\":\"From Windows ✓\"}]}") && got.Contains("read ok"), "Windows → Android: the Android code reads a Windows-made transfer file");
        Check(got.Contains("image fedcba7305918264 2097157 " + Sha(big)) && got.Contains("image 0123456789abcdef 7 "), "Windows → Android: images arrive intact");
        Check(Java("readpnt", fromWindows, "0000000000") == "wrong pin", "Windows → Android: the Android code rejects a wrong PIN");

        // Transfer code (kdfType 3): both directions, a wrong or missing code is refused, and typing is forgiving.
        string code = Transfer.NewCode(), coded = Path.Combine(work, "coded.pnt");
        using (var f = File.Create(coded))
            Transfer.Write(f, "1357924680", code, Transfer.ARGON_TRANSFER, "{}", "{\"v\":1,\"notes\":[{\"title\":\"Coded ✓\"}]}", "[]", new List<string>(), id => null);
        Transfer.Header ch; using (var f = File.OpenRead(coded)) ch = Transfer.ReadHeader(f);
        Check(ch.NeedsCode && ch.MemKiB == 128 * 1024 && ch.Iterations == 4, "Transfer code: the header says a code is needed (Argon2id 128 MiB, t=4)");
        string got2 = Java("readpnt", coded, "1357924680", code);
        string other = Transfer.NewCode();
        Check(got2.Contains("Coded ✓") && got2.Contains("read ok") && Java("readpnt", coded, "1357924680", other) == "wrong pin" && !Java("readpnt", coded, "1357924680").Contains("read ok"),
            "Windows → Android: the Android code opens a coded file with PIN + code, not with a wrong code or the PIN alone");
        string fromAndroidCoded = Path.Combine(work, "android-coded.pnt");
        Java("writepnt", fromAndroidCoded, "2468013579", code);
        var cs = new Sink();
        using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", Transfer.NormalizeCode(code.ToLowerInvariant().Insert(8, " - ")), cs);
        bool wrongCode = false, noCode = false;
        try { using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", other, new Sink()); } catch (Transfer.WrongPin) { wrongCode = true; }
        try { using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", new Sink()); } catch (IOException e) { noCode = !(e is Transfer.WrongPin); }
        Check(cs.D != null && cs.D.Contains("From Android ✓") && wrongCode && noCode, "Android → Windows: a coded Android file opens with PIN + code (typed in lowercase with spaces and a dash), not with a wrong code or none");
        Check(Transfer.NormalizeCode("0123-4567-89ab-cde") == null && Transfer.NormalizeCode("OIL1-2345-6789-ABCD") == "0111234567 89ABCD".Replace(" ", "") && code.Length == 16 && code.All(c => "0123456789ABCDEFGHJKMNPQRSTVWXYZ".IndexOf(c) >= 0),
            "Transfer code: 16 Crockford base32 characters; O/I/L read as 0/1; a 15-character code is refused");
    }

    static Dictionary<string, string> Sections(string text)
    {
        var d = new Dictionary<string, string>(); string key = null; var sb = new StringBuilder();
        foreach (var line in text.Split('\n'))
        {
            if (line.StartsWith("== ")) { if (key != null) d[key] = sb.ToString().Trim(); key = line.Substring(3); sb.Clear(); }
            else sb.AppendLine(line);
        }
        if (key != null) d[key] = sb.ToString().Trim();
        return d;
    }

    static string Canon(string json)
    {
        // notes from a zip may come in a different order (Java uses a HashMap): compare them sorted
        var o = Json.Obj(json);
        var notes = ((object[])o["notes"]).Select(Json.Write).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var skipped = ((object[])o["skipped"]).Select(x => (string)x).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        return string.Join("|", notes) + "#" + string.Join("|", skipped);
    }

    // Hostile imports from the fuzzing pass: these crashed (stack overflow) or hung the app before the fix.
    static void ImporterHostile()
    {
        Func<string, byte[], byte[]> zip = (name, data) =>
        {
            var ms = new MemoryStream();
            using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true)) using (var s = z.CreateEntry(name).Open()) s.Write(data, 0, data.Length);
            return ms.ToArray();
        };
        string deep = "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>" + string.Concat(Enumerable.Repeat("<w:tbl>", 100000))
            + "<w:p><w:r><w:t>x</w:t></w:r></w:p>" + string.Concat(Enumerable.Repeat("</w:tbl>", 100000)) + "</w:body></w:document>";
        bool ok = false;
        var t = new Thread(() => { var r = new Importer.Result(); Importer.ParseFile("deep.docx", zip("word/document.xml", Encoding.UTF8.GetBytes(deep)), r); ok = r.Notes.Count == 0 && r.Skipped.Count == 1; });
        t.Start(); t.Join(); // a regression would kill the whole test run here (stack overflow can't be caught)
        Check(ok, "Import: a .docx nested 100,000 levels deep is refused, not a crash");
        var sw = Stopwatch.StartNew(); var r2 = new Importer.Result();
        Importer.ParseFile("z.zip", zip(new string('-', 60000) + "1.txt", Encoding.UTF8.GetBytes("hello")), r2);
        Importer.ParseFile("z.zip", zip(new string(' ', 60000) + "x.txt", Encoding.UTF8.GetBytes("hello")), r2);
        Check(r2.Notes.Count == 2 && sw.ElapsedMilliseconds < 5000, "Import: 60,000-character file names import in " + sw.ElapsedMilliseconds + " ms (hung for over 90 s before)");
    }

    static void ImporterParity(string samples)
    {
        var expected = Sections(Java("import", samples));
        var files = new DirectoryInfo(samples).GetFiles().OrderBy(f => f.Name, StringComparer.Ordinal).ToList();
        int same = 0;
        foreach (var f in files)
        {
            var r = new Importer.Result();
            Importer.ParseFile(f.Name, File.ReadAllBytes(f.FullName), r);
            bool eq = expected.ContainsKey(f.Name) && Canon(expected[f.Name]) == Canon(r.ToJson());
            if (eq) same++; else Console.WriteLine("   differs: " + f.Name + "\n   java: " + (expected.ContainsKey(f.Name) ? expected[f.Name] : "?") + "\n   c#:   " + r.ToJson());
        }
        var sr = new Importer.Result();
        Importer.ParseSharedText("Quick idea", "Remember to:\n- water plants\n- feed cat\n☐ call mum\n1. one\n# Head", sr);
        bool shared = Canon(expected["shared text"]) == Canon(sr.ToJson());
        Check(same == files.Count && shared, "Importer gives the same notes as the Android app for all " + files.Count + " sample files and shared text");
    }

    static Dictionary<string, string> Unzip(byte[] zip)
    {
        using (var z = new ZipArchive(new MemoryStream(zip)))
            return z.Entries.ToDictionary(e => e.FullName, e => { var m = new MemoryStream(); using (var s = e.Open()) s.CopyTo(m); return Sha(m.ToArray()); });
    }

    static void ExporterParity()
    {
        string spec = "{\"format\":\"docx\",\"name\":\"Two pages\",\"files\":[" +
            "{\"name\":\"Plan.docx\",\"doc\":{\"title\":\"📌 Plan\",\"blocks\":[{\"type\":\"h1\",\"runs\":[{\"t\":\"Goals\"}]},{\"type\":\"p\",\"runs\":[{\"t\":\"Bold \",\"b\":true},{\"t\":\"red\",\"c\":\"#D44C47\",\"bg\":\"#FDEBEC\"},{\"t\":\"line\\nbreak\\ttab <&>\"}]}," +
            "{\"type\":\"ul\",\"runs\":[{\"t\":\"one\"}]},{\"type\":\"ol\",\"runs\":[{\"t\":\"first\"}]},{\"type\":\"ol\",\"runs\":[{\"t\":\"second\"}]},{\"type\":\"p\",\"runs\":[]},{\"type\":\"ol\",\"runs\":[{\"t\":\"restart\"}]}," +
            "{\"type\":\"todo\",\"checked\":true,\"runs\":[{\"t\":\"done\"}]},{\"type\":\"quote\",\"runs\":[{\"t\":\"q\",\"i\":true,\"u\":true,\"s\":true}]},{\"type\":\"hr\"}," +
            "{\"type\":\"table\",\"rows\":[[{\"runs\":[{\"t\":\"A\"}]},{\"runs\":[{\"t\":\"B\"}]}],[{\"runs\":[{\"t\":\"1\"}]}]]},{\"type\":\"img\",\"img\":{\"id\":\"00112233aabbccdd\",\"w\":50,\"pw\":800,\"ph\":600}}]}}," +
            "{\"name\":\"Plan.docx\",\"doc\":{\"title\":\"\",\"blocks\":[{\"type\":\"table\",\"rows\":[[{\"runs\":[{\"t\":\"x\"}]}]]}]}}]}";
        string specFile = Path.Combine(work, "spec.json");
        File.WriteAllText(specFile, spec, new UTF8Encoding(false));
        string jout = Java("export", specFile, work);
        Func<string, byte[]> img = id => Encoding.UTF8.GetBytes("img-" + id);
        var o = Exporter.Build(Json.Obj(spec), img);
        Check(jout.StartsWith("name " + o.Name + " mime " + o.Mime + " count 2"), "Exporter names the zip the same as Android (" + o.Name + ")");
        var j = Unzip(File.ReadAllBytes(Path.Combine(work, "java-" + o.Name)));
        var c = Unzip(o.Bytes);
        bool same = j.Count == c.Count && j.Keys.All(k => c.ContainsKey(k));
        // compare each inner docx part by part
        using (var zj = new ZipArchive(new MemoryStream(File.ReadAllBytes(Path.Combine(work, "java-" + o.Name)))))
        using (var zc = new ZipArchive(new MemoryStream(o.Bytes)))
            foreach (var e in zj.Entries)
            {
                var mj = new MemoryStream(); using (var s = e.Open()) s.CopyTo(mj);
                var mc = new MemoryStream(); using (var s = zc.GetEntry(e.FullName).Open()) s.CopyTo(mc);
                var pj = Unzip(mj.ToArray()); var pc = Unzip(mc.ToArray());
                foreach (var k in pj.Keys) if (!pc.ContainsKey(k) || pc[k] != pj[k]) { same = false; Console.WriteLine("   differs: " + e.FullName + " / " + k); }
            }
        Check(same, "Word export is identical to the Android app's, part by part (headings, lists, tables, colours, images)");
        var txt = Exporter.Build(Json.Obj("{\"format\":\"txt\",\"files\":[{\"name\":\"a/b:c.txt\",\"text\":\"x\\ny\"}]}"), img);
        Check(txt.Name == "a b c.txt" && Encoding.UTF8.GetString(txt.Bytes) == "x\r\ny", "Text export: safe file name and Windows line endings");
    }

    sealed class FakeHost : IHost
    {
        public readonly Dictionary<string, string> Results = new Dictionary<string, string>();
        public readonly List<string> Events = new List<string>();
        readonly AutoResetEvent signal = new AutoResetEvent(false);
        public void Notify(string fn, params object[] args)
        {
            lock (this) { if (fn == "__resolve") Results[(string)args[0]] = (string)args[1]; else Events.Add(fn + " " + string.Join(" ", args.Select(x => Convert.ToString(x)))); }
            signal.Set();
        }
        public string Wait(string id) { for (int i = 0; i < 600; i++) { lock (this) if (Results.ContainsKey(id)) return Results[id]; signal.WaitOne(100); } return null; }
        public string WaitEvent(string prefix) { for (int i = 0; i < 600; i++) { lock (this) { var e = Events.FirstOrDefault(x => x.StartsWith(prefix)); if (e != null) { Events.Remove(e); return e; } } signal.WaitOne(100); } return null; }
        public void SaveFile(string n, string m) { } public void PrintHtml(string t, string h) { } public void PickTransferFolder() { }
        public void SetTransferMode(bool on) { } public void ThemeChanged(string p) { } public void MoveApp() { } public void DeleteApp() { }
        public void FileOpApproved() { Events.Add("approved"); } public void Unlocked() { Events.Add("unlocked"); } public void Relocked() { Events.Add("relocked"); }
    }

    static int seq;
    static Dictionary<string, object> Call(Vault v, FakeHost h, string method, string arg = "")
    {
        string id = "t" + (++seq);
        v.Call(id, method, arg);
        return Json.Obj(h.Wait(id));
    }

    static string TpmKeyOf(string vaultFile)
    {
        var b = File.ReadAllBytes(vaultFile);
        if (b[5] != 2) return null;
        int pos = 4 + 1 + 1 + 1 + 1 + 4 + 4 + 1 + 16 + 2;
        return Encoding.ASCII.GetString(b, pos + 1, b[pos]);
    }

    static byte[] U32(uint v) { return new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v }; }
    static byte[] A(string s) { return Encoding.ASCII.GetBytes(s); }
    static bool Has(byte[] b, string s) { return Encoding.GetEncoding(28591).GetString(b).Contains(s); }
    static byte[] Box(string type, params byte[][] parts) { byte[] body = Bytes.Concat(parts); return Bytes.Concat(U32((uint)body.Length + 8), A(type), body); }

    /// <summary>An MP4 laid out like a phone video: recording times, a location and maker tag, a video track and a GPS track whose sample sits in mdat.</summary>
    static byte[] TestMp4()
    {
        byte[] ftyp = Box("ftyp", A("isom"), U32(0), A("isommp41")), video = A("VIDEOFRAME-DATA!"), gps = A("GPS+48.8584+002.2945");
        Func<uint, byte[]> moov = at =>
        {
            Func<string, uint, uint, byte[]> trak = (handler, off, len) => Box("trak",
                Box("tkhd", new byte[4], U32(0x5A5A5A5A), U32(0x5A5A5A5A), new byte[72]),
                Box("mdia", Box("mdhd", new byte[4], U32(0x5A5A5A5A), U32(0x5A5A5A5A), new byte[12]),
                    Box("hdlr", new byte[8], A(handler), new byte[12], A("handler\0")),
                    Box("minf", Box("stbl", Box("stsc", new byte[4], U32(1), U32(1), U32(1), U32(1)), Box("stsz", new byte[4], U32(0), U32(1), U32(len)), Box("stco", new byte[4], U32(1), U32(off))))));
            return Box("moov", Box("mvhd", new byte[4], U32(0x5A5A5A5A), U32(0x5A5A5A5A), new byte[88]),
                Box("udta", Box("Lxyz", A("+48.8584+002.2945/"))), Box("meta", new byte[4], Box("keys", A("com.apple.quicktime.make Apple iPhone 15"))),
                trak("vide", at, (uint)video.Length), trak("meta", at + (uint)video.Length, (uint)gps.Length));
        };
        uint start = (uint)(ftyp.Length + moov(0).Length + 8);
        return Bytes.Concat(ftyp, moov(start), Box("mdat", video, gps));
    }

    static byte[] TestWav() { return Bytes.Concat(A("RIFF"), BitConverter.GetBytes(4 + 24 + 30 + 16), A("WAVE"), A("fmt "), BitConverter.GetBytes(16), new byte[] { 1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0 }, A("LIST"), BitConverter.GetBytes(22), A("INFOIART"), BitConverter.GetBytes(10), A("secret-ar\0"), A("data"), BitConverter.GetBytes(8), new byte[8]); }

    static void MediaClean()
    {
        string kind;
        byte[] mp4 = TestMp4(), m = Media.Clean((byte[])mp4.Clone(), ".mp4", out kind);
        Check(kind == "video" && m.Length == mp4.Length && Has(m, "ftyp") && Has(m, "VIDEOFRAME-DATA!"), "Media: MP4 cleaned in place (same size, so the video's sample offsets still hold) and the video data kept");
        Check(Has(mp4, "48.8584") && !Has(m, "48.8584") && !Has(m, "iPhone"), "Media: MP4 location (user data, Apple metadata and the GPS track's samples) and camera model removed");
        Check(!Has(m, "ZZZZ") && Encoding.ASCII.GetString(m).Split(new[] { "trak" }, StringSplitOptions.None).Length == 2, "Media: MP4 recording dates zeroed and the GPS track unlinked");
        Check(Throws<InvalidDataException>(() => Media.Clean(Bytes.Slice(mp4, 0, mp4.Length - 30), ".mp4", out kind)) && Throws<InvalidDataException>(() => Media.Clean(mp4, ".webm", out kind)),
            "Media: a damaged clip or a format it can't clean is refused, not stored with its metadata");

        byte[] frames = Bytes.Concat(new byte[] { 0xFF, 0xFB, 0x90, 0x00 }, new byte[100]);
        byte[] id3 = Bytes.Concat(A("ID3"), new byte[] { 4, 0, 0, 0, 0, 0, 20 }, A("TIT2secret-title-xyz"));
        byte[] mp3 = Media.Clean(Bytes.Concat(id3, frames, A("TAG"), A("secret-v1".PadRight(125))), ".mp3", out kind);
        Check(kind == "audio" && mp3.Length == frames.Length && mp3[0] == 0xFF && !Has(mp3, "secret"), "Media: MP3 tags (ID3v1 and ID3v2) cut off, the audio kept");

        byte[] wav = Media.Clean(TestWav(), ".wav", out kind);
        Check(Has(TestWav(), "secret") && !Has(wav, "secret") && Has(wav, "fmt ") && Has(wav, "data") && BitConverter.ToInt32(wav, 4) == wav.Length - 8 && wav.Length == 12 + 24 + 16,
            "Media: WAV info chunks (artist, software, dates) dropped, the format and audio kept");

        // A photo carrying its camera, date and GPS position, the way a phone saves it.
        byte[] jpg;
        using (var bmp = new Bitmap(400, 300))
        {
            using (var g = Graphics.FromImage(bmp)) g.Clear(Color.Teal);
            Action<int, short, byte[]> tag = (id, type, v) => { var pi = (System.Drawing.Imaging.PropertyItem)System.Runtime.Serialization.FormatterServices.GetUninitializedObject(typeof(System.Drawing.Imaging.PropertyItem)); pi.Id = id; pi.Type = type; pi.Len = v.Length; pi.Value = v; bmp.SetPropertyItem(pi); };
            tag(0x010F, 2, A("SecretCam\0")); tag(0x0132, 2, A("2026:01:02 03:04:05\0")); tag(0x0001, 2, A("N\0"));
            tag(0x0002, 5, Bytes.Concat(BitConverter.GetBytes(48), BitConverter.GetBytes(1), BitConverter.GetBytes(51), BitConverter.GetBytes(1), BitConverter.GetBytes(30), BitConverter.GetBytes(1)));
            var ms = new MemoryStream(); bmp.Save(ms, System.Drawing.Imaging.ImageFormat.Jpeg); jpg = ms.ToArray();
        }
        int[] tracked = { 0x010F, 0x0110, 0x0132, 0x9003, 0x8825, 0x0001, 0x0002, 0x0003, 0x0004 };
        Func<byte[], bool> anyTag = b => { using (var im = Image.FromStream(new MemoryStream(b))) return im.PropertyIdList.Any(tracked.Contains); };
        byte[] outJpg = Images.Process(jpg, ".jpg").Bytes;
        Check(anyTag(jpg) && Has(jpg, "SecretCam") && !anyTag(outJpg) && !Has(outJpg, "SecretCam") && !Has(outJpg, "2026:01:02"), "Images: camera, date and GPS position removed from added photos");
    }

    static bool Throws<T>(Action a) where T : Exception { try { a(); return false; } catch (T) { return true; } }

    static bool TpmKeyExists(string name) { try { Tpm.Encrypt(name, new byte[8]); return true; } catch (Tpm.TpmException e) { return !e.Missing; } }

    static void VaultLifecycle()
    {
        string dir = Path.Combine(work, "data"), cache = Path.Combine(work, "cache");
        var h = new FakeHost();
        var v = new Vault(h, dir, cache);
        string pin = "4829103756", vf = Path.Combine(dir, "vault.bin");
        Check(!Json.Bool(Call(v, h, "status"), "setup"), "Vault: starts empty");
        Check(Json.Bool(Call(v, h, "setup", "{\"pin\":\"" + pin + "\",\"data\":\"{\\\"v\\\":1,\\\"notes\\\":[]}\"}"), "ok"), "Vault: PIN created");
        string key1 = TpmKeyOf(vf);
        Check(key1 != null && TpmKeyExists(key1), "Vault: the data key is locked by a TPM key (" + key1 + ")");
        Check(Json.Bool(Call(v, h, "info"), "hardware"), "Vault: reports hardware (TPM) protection");
        Check(!File.ReadAllText(vf, Encoding.GetEncoding(28591)).Contains("notes"), "Vault: nothing readable in the file");
        Call(v, h, "lock");
        // Each wrong PIN counts against Windows' TPM anti-guessing limit for this user (a few per several hours), so only on request.
        if (Environment.GetEnvironmentVariable("PN_TEST_WRONG_PIN") == "1")
        {
            var bad = Call(v, h, "unlock", "0000000000");
            Check(Json.Str(bad, "error") == "wrong_pin" && Json.Int(bad, "left", -1) == 4, "Vault: wrong PIN refused by the TPM and counted (4 tries left)");
        }
        var good = Call(v, h, "unlock", pin);
        Check(Json.Bool(good, "ok") && Json.Str(good, "data") == "{\"v\":1,\"notes\":[]}" && h.Events.Remove("unlocked"), "Vault: right PIN opens it");
        Call(v, h, "save", "{\"v\":1,\"notes\":[{\"title\":\"secret ✓\"}]}");
        Call(v, h, "lock");
        Check(Json.Str(Call(v, h, "unlock", pin), "data").Contains("secret ✓"), "Vault: saved notes survive lock/unlock");

        string png = Path.Combine(work, "pic.png");
        using (var bmp = new Bitmap(2000, 1000)) { using (var g = Graphics.FromImage(bmp)) g.Clear(Color.SteelBlue); bmp.Save(png); }
        v.AddImages(new List<string> { png });
        string added = h.WaitEvent("__imagesAdded");
        Check(added != null && added.Contains("\"pw\":1600") && added.EndsWith(" 0"), "Vault: picture added, shrunk to 1600px and encrypted");
        string imgId = added == null ? "" : added.Substring(added.IndexOf("\"id\":\"") + 6, 16);
        var gi = Call(v, h, "getImage", imgId);
        if (!Json.Bool(gi, "ok")) Console.WriteLine("   id=" + imgId + " got: " + Json.Write(gi).Substring(0, Math.Min(200, Json.Write(gi).Length)));
        Check(Json.Str(gi, "data", "").StartsWith("data:image/png;base64,iVBOR"), "Vault: picture reads back (PNG with alpha kept as PNG, like Android)");

        string mp4f = Path.Combine(work, "clip.mp4"), wavf = Path.Combine(work, "voice.wav"), txtf = Path.Combine(work, "clip.webm");
        File.WriteAllBytes(mp4f, TestMp4()); File.WriteAllBytes(wavf, TestWav()); File.WriteAllBytes(txtf, TestMp4());
        v.AddMedia(new List<string> { mp4f, wavf, txtf });
        string madd = h.WaitEvent("__mediaAdded") ?? "";
        var mids = System.Text.RegularExpressions.Regex.Matches(madd, "\"id\":\"([0-9a-f]{16})\"").Cast<System.Text.RegularExpressions.Match>().Select(x => x.Groups[1].Value).ToList();
        Check(mids.Count == 2 && madd.Contains("\"kind\":\"video\"") && madd.Contains("\"kind\":\"audio\"") && madd.EndsWith(" 1"), "Vault: a video and a sound added; a format it can't clean refused");
        if (mids.Count == 2)
        {
            byte[] back = v.ReadMediaAsync(mids[0]).Result, onDisk = File.ReadAllBytes(Path.Combine(dir, "images", mids[0] + ".bin"));
            Check(back != null && Has(back, "VIDEOFRAME-DATA!") && !Has(back, "48.8584") && !Has(onDisk, "VIDEOFRAME") && !Has(onDisk, "ftyp"), "Vault: the clip is stored encrypted and plays back without its location");
            Check(!Json.Bool(Call(v, h, "getImage", mids[0]), "ok") && v.ReadMediaAsync(imgId).Result == null, "Vault: a clip can't be read as a picture or a picture as a clip");
        }

        string imgFile = Path.Combine(dir, "images", imgId + ".bin");
        byte[] imgBefore = File.ReadAllBytes(imgFile), logBefore = File.ReadAllBytes(Path.Combine(dir, "logmain.bin"));
        Check(Json.Bool(Call(v, h, "changePin", "{\"old\":\"" + pin + "\",\"pin\":\"7305918264\"}"), "ok"), "Vault: PIN changed");
        Check(!Bytes.Equal(File.ReadAllBytes(imgFile), imgBefore) && !Bytes.Equal(File.ReadAllBytes(Path.Combine(dir, "logmain.bin")), logBefore)
            && Json.Str(Call(v, h, "getImage", imgId), "data", "").StartsWith("data:image/png;base64,iVBOR") && (mids.Count < 1 || v.ReadMediaAsync(mids[0]).Result != null)
            && Json.Str(Call(v, h, "getLog"), "log", "").Contains("Unlocked") && Directory.GetFiles(Path.Combine(dir, "images"), "*.new").Length == 0,
            "Vault: changing the PIN re-encrypts pictures, clips and the log under a new data key; all still read back, no leftovers");
        string key2 = TpmKeyOf(vf);
        Check(key2 != key1 && !TpmKeyExists(key1) && TpmKeyExists(key2), "Vault: changing the PIN makes a new TPM key and deletes the old one");
        pin = "7305918264";

        var prep = Call(v, h, "prepareTransfer", pin);
        Check(Json.Bool(prep, "ok") && Json.Int(prep, "images", 0) == 1 && Json.Int(prep, "media", 0) == 2, "Vault: transfer file prepared (the picture goes, the 2 clips stay: the phone app shows pictures only)");
        string got = Java("readpnt", Path.Combine(cache, "transfer", "transfer.pnt"), pin);
        Check(got.Contains("secret ✓") && got.Contains("image " + imgId) && got.Contains("read ok"), "Windows → Android: the Android code opens this PC's transfer file with the PIN");

        // Backup: everything including the clips, under the heavy KDF, read back before it's offered; restoring it keeps the file.
        byte[] clip0 = mids.Count > 0 ? v.ReadMediaAsync(mids[0]).Result : null;
        var bk = Call(v, h, "prepareTransfer", "{\"pin\":\"" + pin + "\",\"backup\":true}");
        string bkFile = Path.Combine(work, "backup.pnt");
        File.Copy(Path.Combine(cache, "transfer", "transfer.pnt"), bkFile, true);
        Transfer.Header bh; using (var f = File.OpenRead(bkFile)) bh = Transfer.ReadHeader(f);
        var bs = new Sink(); using (var f = File.OpenRead(bkFile)) Transfer.Read(f, pin, bs);
        Check(Json.Bool(bk, "ok") && Json.Int(bk, "clips", 0) == 2 && bs.Img.Count == 1 && bs.Clips.Count == 2 && bs.M.Contains("\"backup\":true") && bh.MemKiB == 512 * 1024,
            "Backup: carries the picture and both clips, under the heavy KDF (512 MiB)");
        Check(Java("readpnt", bkFile, pin).Contains("read ok"), "Backup: the Android code still reads it, skipping the clips (unknown record kind)");
        var bhost = new FakeHost(); var bv = new Vault(bhost, Path.Combine(work, "restored"), Path.Combine(work, "restoredcache"));
        bv.TransferPicked(bkFile); bhost.WaitEvent("__transferPicked");
        var br = Call(bv, bhost, "restoreTransfer", pin);
        Check(Json.Bool(br, "ok") && Json.Bool(br, "backup") && Json.Int(br, "images", 0) == 1 && Json.Int(br, "media", 0) == 2 && !Json.Bool(br, "deleted") && File.Exists(bkFile)
            && clip0 != null && Bytes.Equal(bv.ReadMediaAsync(mids[0]).Result ?? new byte[0], clip0), "Backup: restores the picture and clips on another PC, and the backup file is kept");
        bv.EraseEverything(); // its TPM keys

        Call(v, h, "erase");
        Check(!File.Exists(vf) && !TpmKeyExists(key2) && Directory.GetFiles(Path.Combine(dir, "images")).Length == 0, "Vault: erase removes notes, pictures and the TPM key");

        string fromAndroid = Path.Combine(work, "android2.pnt");
        Java("writepnt", fromAndroid, "2468013579");
        v.TransferPicked(fromAndroid);
        string picked = h.WaitEvent("__transferPicked");
        Check(picked != null && picked.Contains("\"pinLength\":10"), "Restore: an Android transfer file is recognised");
        var rest = Call(v, h, "restoreTransfer", "2468013579");
        Check(Json.Bool(rest, "ok") && Json.Str(rest, "data").Contains("From Android ✓") && Json.Int(rest, "images", 0) == 2 && Json.Bool(rest, "deleted"), "Android → Windows: restored into a new TPM-locked vault, transfer file deleted");
        Check(Json.Str(rest, "from") == "Galaxy test · Android 14", "Restore: shows which device it came from");
        Call(v, h, "lock");
        Check(Json.Str(Call(v, h, "unlock", "2468013579"), "data").Contains("From Android ✓"), "Restore: the Android PIN now opens it on this PC");
        Check(Json.Str(Call(v, h, "getImage", "ffeeddccbbaa9988"), "data", "").Length > 4000000, "Restore: the 3 MB Android image is readable");
        var log = Json.Str(Call(v, h, "getLog"), "log");
        Check(log.Contains("Restored from a transfer (from Galaxy test") && log.Contains("Unlocked"), "Activity log is kept (encrypted)");

        // The fix: the activity log is encrypted with the data key, so the no-PIN TPM key can't read the history.
        byte[] logMagic = Encoding.ASCII.GetBytes("PNL1");
        Call(v, h, "lock");
        v.LogAsync("Wrong PIN entered");   // what Failure() logs while locked; avoids a real wrong PIN (TPM anti-guess limit)
        Call(v, h, "status");              // single worker queue: when this returns, the LogAsync has run
        Check(File.Exists(Path.Combine(dir, "log.bin")) && TpmKeyExists(v.LogKeyName), "Activity log: a locked-time event is buffered under the no-PIN key");

        // Replay the red-team attack: no-PIN TPM key -> pending key -> try to read the MAIN log. Must fail.
        byte[] pendBlob = File.ReadAllBytes(Path.Combine(dir, "logkey.bin"));
        byte[] noPinKey = Tpm.Decrypt(v.LogKeyName, null, Bytes.Slice(pendBlob, 1, pendBlob.Length - 1));
        byte[] mainBytes = File.ReadAllBytes(Path.Combine(dir, "logmain.bin"));
        bool crackedMain; try { AesGcm.Decrypt(noPinKey, Bytes.Slice(mainBytes, 4, 12), logMagic, mainBytes, 16); crackedMain = true; } catch { crackedMain = false; }
        Check(!crackedMain, "Activity log: the main history can't be read with the no-PIN key (needs the PIN)");

        // What the attacker CAN read (the pending file) holds only the locked-time event, never the history.
        byte[] pendBytes = File.ReadAllBytes(Path.Combine(dir, "log.bin"));
        string pendPlain = Encoding.UTF8.GetString(AesGcm.Decrypt(noPinKey, Bytes.Slice(pendBytes, 4, 12), logMagic, pendBytes, 16));
        Check(pendPlain.Contains("Wrong PIN entered") && !pendPlain.Contains("Unlocked") && !pendPlain.Contains("Restored"), "Activity log: the no-PIN pending file leaks only locked-time events, not the history");

        // On unlock the pending event folds into the main log and the pending file is cleared.
        Call(v, h, "unlock", "2468013579");
        string log2 = Json.Str(Call(v, h, "getLog"), "log");
        Check(log2.Contains("Wrong PIN entered") && log2.Contains("Unlocked"), "Activity log: locked-time events fold into the main log on unlock");
        Check(!File.Exists(Path.Combine(dir, "log.bin")), "Activity log: the pending file is cleared after folding");

        string key3 = TpmKeyOf(vf);
        v.EraseEverything();
        Check(!TpmKeyExists(key3) && !TpmKeyExists(v.LogKeyName), "Clean-up: no LocalNote TPM keys left behind");
        AppGuard.UnprotectData(dir);
    }

    static string SetupArg(string pin) { return "{\"pin\":\"" + pin + "\",\"data\":\"{\\\"v\\\":1,\\\"notes\\\":[{\\\"title\\\":\\\"kept ✓\\\"}]}\"}"; }

    /// <summary>0.8.0: data key encrypted in memory, emergency erase PIN, "since last time", idle setting, no-TPM KDF and its migration.</summary>
    static void Hardening080()
    {
        // KeyBox: the key sits encrypted in memory and comes back intact.
        byte[] k = Rand.Bytes(32), copy = (byte[])k.Clone();
        var kb = new KeyBox(k);
        var raw = new byte[32];
        System.Runtime.InteropServices.Marshal.Copy((IntPtr)typeof(KeyBox).GetField("p", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(kb), raw, 0, 32);
        Check(!Bytes.Equal(raw, copy) && kb.Use(x => Bytes.Equal(x, copy)), "KeyBox: the key is stored encrypted (CryptProtectMemory) and opens intact");
        byte[] leaked = null; kb.Use(x => { leaked = x; return 0; });
        Check(leaked.All(b => b == 0), "KeyBox: the opened copy is wiped as soon as it's been used");
        kb.Dispose();
        bool refused; try { kb.Use(x => 0); refused = false; } catch (InvalidOperationException) { refused = true; }
        Check(refused, "KeyBox: after locking, the key is gone");

        // Emergency erase PIN (TPM vault). Never enters a wrong PIN: the duress check runs before the TPM.
        string dir = Path.Combine(work, "duress"), cache = Path.Combine(work, "dcache"), vf = Path.Combine(dir, "vault.bin"), df = Path.Combine(dir, "duress.bin");
        var h = new FakeHost(); var v = new Vault(h, dir, cache);
        string pin = "1357924680";
        Check(Json.Bool(Call(v, h, "setup", SetupArg(pin)), "ok"), "Duress: vault created");
        Check(Json.Str(Call(v, h, "setDuress", "{\"pin\":\"" + pin + "\",\"duress\":\"1357924611\"}"), "error") == "too_close", "Duress: refused when 2 digits or fewer away from the real PIN (a typo mustn't erase)");
        Check(Json.Bool(Call(v, h, "setDuress", "{\"pin\":\"" + pin + "\",\"duress\":\"5550001234\"}"), "ok") && File.Exists(df) && Json.Bool(Call(v, h, "info"), "duress"), "Duress: emergency erase PIN set");
        Check(!Has(File.ReadAllBytes(df), "5550001234"), "Duress: the emergency PIN isn't stored readable");
        Call(v, h, "lock");
        var u1 = Call(v, h, "unlock", pin);
        Check(Json.Bool(u1, "ok") && Json.Str(u1, "data").Contains("kept ✓") && File.Exists(vf), "Duress: the real PIN still opens the notes");
        Check(Json.Int(u1, "wrongSince", -1) == 0, "Since last time: no wrong PINs reported");
        Call(v, h, "lock");
        v.LogAsync("Wrong PIN entered"); Call(v, h, "status"); // what a wrong PIN logs, without spending a TPM attempt
        var u2 = Call(v, h, "unlock", pin);
        Check(Json.Int(u2, "wrongSince", -1) == 1 && Convert.ToInt64(u2["last"]) > 0, "Since last time: the previous unlock time and 1 wrong PIN since are reported");
        var cp = Call(v, h, "changePin", "{\"old\":\"" + pin + "\",\"pin\":\"2468097531\"}");
        Check(Json.Bool(cp, "ok") && Json.Bool(cp, "duressOff") && !File.Exists(df), "Duress: changing the PIN turns the emergency PIN off (it could now be a typo away)");
        pin = "2468097531";
        Call(v, h, "setDuress", "{\"pin\":\"" + pin + "\",\"duress\":\"5550001234\"}");
        string tpmKey = TpmKeyOf(vf);
        Call(v, h, "lock");
        var wiped = Call(v, h, "unlock", "5550001234");
        Check(Json.Str(wiped, "error") == "reset" && !File.Exists(vf) && !File.Exists(df) && !TpmKeyExists(tpmKey), "Duress: the emergency PIN erases the vault, its TPM key and itself");
        Check(!Json.Bool(Call(v, h, "status"), "setup") && !File.Exists(Path.Combine(dir, "logmain.bin")) && !File.Exists(Path.Combine(dir, "log.bin")), "Duress: the app is back to first-run, with no log entry saying why");

        // Idle lock setting: only 1-15 minutes, and a tampered prefs file can't switch it off.
        Call(v, h, "setup", SetupArg(pin));
        Check(Json.Str(Call(v, h, "setIdle", "99"), "error") == "bad_value" && Json.Bool(Call(v, h, "setIdle", "10"), "ok") && v.IdleMinutes == 10, "Idle lock: set to 10 minutes; 99 refused");
        Check(Json.Int(Call(v, h, "info"), "idleMin", 0) == 10, "Idle lock: shown in Settings");
        AppGuard.DataWrite(dir, () => File.WriteAllText(Path.Combine(dir, "prefs.json"), "{\"idleMin\":0}"));
        Check(new Vault(new FakeHost(), dir, cache).IdleMinutes == 1, "Idle lock: a tampered value (0) is clamped to 1 minute, never off");
        v.EraseEverything();
        AppGuard.UnprotectData(dir);

        // PCs without a TPM (simulated).
        Tpm.SimulateMissing = true;
        try
        {
            string nd = Path.Combine(work, "notpm"), nvf = Path.Combine(nd, "vault.bin");
            var nh = new FakeHost(); var nv = new Vault(nh, nd, cache);
            Check(!Json.Bool(Call(nv, nh, "status"), "tpm"), "No TPM: the lock screen is told (reduced protection notice)");
            Call(nv, nh, "setup", SetupArg(pin));
            byte[] hb = File.ReadAllBytes(nvf);
            Check(hb[5] == 0 && Bytes.GetInt(hb, 12) == 512 * 1024 && Bytes.GetInt(hb, 8) == 4, "No TPM: a new vault uses Argon2id 512 MiB, t=4");
            Call(nv, nh, "lock");
            var sw = Stopwatch.StartNew();
            Check(Json.Str(Call(nv, nh, "unlock", pin), "data").Contains("kept ✓"), "No TPM: it opens with the PIN (" + sw.ElapsedMilliseconds + " ms)");
            nv.EraseEverything();
            AppGuard.UnprotectData(nd);

            // An older PIN-only vault (64 MiB), built byte for byte, moves to the heavier settings at its next unlock.
            string od = Path.Combine(work, "oldnotpm"), ovf = Path.Combine(od, "vault.bin");
            Directory.CreateDirectory(od);
            byte[] dk = Rand.Bytes(32), salt = Rand.Bytes(16), magic = Encoding.ASCII.GetBytes("PNV1");
            byte[] pk = Vault.Derive(pin, salt, Vault.ARGON), iv1 = Rand.Bytes(12);
            byte[] inner = Bytes.Concat(iv1, AesGcm.Encrypt(pk, iv1, magic, dk));
            var ms = new MemoryStream(); ms.Write(magic, 0, 4); ms.WriteByte(2); ms.WriteByte(0); ms.WriteByte(2); ms.WriteByte(10);
            Bytes.PutInt(ms, 3); Bytes.PutInt(ms, 65536); ms.WriteByte(4); ms.Write(salt, 0, 16); Bytes.PutShort(ms, inner.Length); ms.Write(inner, 0, inner.Length);
            byte[] hdr = ms.ToArray(), iv2 = Rand.Bytes(12);
            File.WriteAllBytes(ovf, Bytes.Concat(hdr, iv2, AesGcm.Encrypt(dk, iv2, hdr, Encoding.UTF8.GetBytes("{\"v\":1,\"notes\":[{\"title\":\"old ✓\"}]}"))));
            var oh = new FakeHost(); var ov = new Vault(oh, od, cache);
            var ou = Call(ov, oh, "unlock", pin);
            byte[] nh2 = File.ReadAllBytes(ovf);
            Check(Json.Str(ou, "data").Contains("old ✓") && Bytes.GetInt(nh2, 12) == 512 * 1024 && !File.Exists(ovf + ".bak"), "No TPM: an older 64 MiB vault is strengthened at unlock, and its backup removed once the new file was checked");
            Call(ov, oh, "save", "{\"v\":1,\"notes\":[{\"title\":\"old ✓ edited\"}]}");
            Call(ov, oh, "lock");
            Check(Json.Str(Call(ov, oh, "unlock", pin), "data").Contains("old ✓ edited") && Json.Str(Call(ov, oh, "getLog"), "log").Contains("Protection strengthened"), "No TPM: the strengthened vault keeps working, and the log says so");
            ov.EraseEverything();
            AppGuard.UnprotectData(od);
        }
        finally { Tpm.SimulateMissing = false; }

        Check(PcCheck.Describe(1) == "on" && PcCheck.Describe(2) == "off" && PcCheck.Describe(5) == "suspended" && PcCheck.Describe(null) == "unknown", "This PC: BitLocker states are read correctly");
        var pc = PcCheck.Status();
        Console.WriteLine("     (this PC: BitLocker " + pc["bitlocker"] + ", hibernation file " + pc["hiberfil"] + ", page file encrypted " + pc["pagefileEncrypted"] + ")");
        Check((new DirectoryInfo(dir).Attributes & FileAttributes.NotContentIndexed) != 0, "Data folder is excluded from Windows Search indexing");
    }

    static bool Throws(Action a) { try { a(); return false; } catch (UnauthorizedAccessException) { return true; } catch (IOException) { return true; } }

    static void Protection()
    {
        string parent = Path.Combine(work, "where");
        string dir = Path.Combine(parent, "LocalNote"), exe = Path.Combine(dir, "LocalNote.exe");
        Directory.CreateDirectory(dir);
        File.WriteAllText(exe, "MZ fake");
        AppGuard.ProtectApp(dir, exe);
        Check(Throws(() => File.Delete(exe)), "Protection: the exe can't be deleted");
        Check(Throws(() => File.Move(exe, Path.Combine(parent, "x.exe"))), "Protection: the exe can't be moved out of its folder");
        Check(Throws(() => File.WriteAllText(exe, "tampered")), "Protection: the exe can't be overwritten");
        Check(Throws(() => Directory.Delete(dir, true)) && File.Exists(exe), "Protection: the folder can't be deleted (del / rd / Remove-Item)");
        Check(Throws(() => File.WriteAllText(Path.Combine(dir, "mscoree.dll"), "x")) && Throws(() => Directory.CreateDirectory(Path.Combine(dir, "sub"))), "Protection: nothing can be added next to the exe (no DLL planting)");
        File.Copy(exe, Path.Combine(parent, "copy.exe"));
        Check(File.Exists(Path.Combine(parent, "copy.exe")), "Protection: copying is still allowed (copies don't carry notes)");
        AppGuard.UnprotectApp(dir, exe);
        Check(!Throws(() => Directory.Delete(dir, true)), "Protection: lifted (after the PIN), the folder deletes normally");

        string data = Path.Combine(work, "pdata"), f = Path.Combine(data, "vault.bin");
        Directory.CreateDirectory(data); File.WriteAllText(f, "x");
        AppGuard.ProtectFile(f); AppGuard.ProtectDir(data);
        Check(Throws(() => File.Delete(f)) && Throws(() => Directory.Delete(data, true)), "Protection: data files can't be deleted");
        AppGuard.UnprotectApp(data, f);
    }
}

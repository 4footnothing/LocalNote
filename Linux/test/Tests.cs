// Self-checks for the Linux version's core (crypto, JSON, vault, transfer, importer). They run on Windows too, which is how
// they're run here: the GTK window and the Linux-only checks (permissions, /proc) are skipped there. Run via test/run-tests.ps1.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using LocalNote;
using AesGcm = LocalNote.AesGcm;

static class Tests
{
    static int fails, seq;
    static string java, work;

    static void Check(bool ok, string what) { Console.WriteLine((ok ? "PASS " : "FAIL ") + what); if (!ok) fails++; }
    static byte[] Unhex(string s) { return Convert.FromHexString(s); }
    static string Sha(byte[] b) { return Rand.Hex(SHA256.HashData(b)).Substring(0, 16); }

    static string Java(params string[] args)
    {
        var psi = new ProcessStartInfo("java") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, CreateNoWindow = true };
        foreach (var a in new[] { "-cp", Path.Combine(java, "classes") + Path.PathSeparator + Path.Combine(java, "json.jar"), "app.privatenotes.Interop" }.Concat(args)) psi.ArgumentList.Add(a);
        psi.Environment["JAVA_TOOL_OPTIONS"] = "-Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8";
        using (var p = Process.Start(psi)) { p.ErrorDataReceived += (s, e) => { }; p.BeginErrorReadLine(); string o = p.StandardOutput.ReadToEnd(); p.WaitForExit(); return o.Replace("\r\n", "\n").TrimEnd('\n'); }
    }

    static int Main(string[] a)
    {
        java = a[0];
        string samples = a[1];
        work = Path.Combine(Path.GetTempPath(), "ln-linux-test-" + Rand.Hex(Rand.Bytes(4)));
        Directory.CreateDirectory(work);
        try
        {
            JsonShapes();
            Crypto();
            Argon();
            TransferInterop();
            ImporterParity(samples);
            VaultLifecycle();
            CleanStart();
            LinuxOnly();
        }
        catch (Exception e) { Console.WriteLine("FAIL crashed: " + e); fails++; }
        finally { try { Directory.Delete(work, true); } catch { } }
        Console.WriteLine(fails == 0 ? "ALL PASSED" : fails + " FAILED");
        return fails;
    }

    static void JsonShapes()
    {
        var o = Json.Obj("{\"a\":1,\"b\":12345678901,\"c\":1.5,\"d\":[true,null,\"x\"],\"e\":{\"f\":\"é ✓\"}}");
        Check(o["a"] is int && o["b"] is long && o["c"] is double && o["d"] is object[] && Json.O(o, "e") != null, "JSON: objects, arrays and numbers come back in the shapes the vault code expects");
        string w = Json.Write(new Dictionary<string, object> { { "s", "<script>\u2028\"\\\n" }, { "n", 5 }, { "l", new List<object> { 1L, false } }, { "z", null } });
        Check(w == "{\"s\":\"\\u003cscript\\u003e\\u2028\\\"\\\\\\n\",\"n\":5,\"l\":[1,false],\"z\":null}", "JSON: written safely for a <script> (" + w + ")");
        Check(Json.Write(Json.Parse(w)) == w, "JSON: round trip");
    }

    static void Crypto()
    {
        byte[] key = Rand.Bytes(32), iv = Rand.Bytes(12), aad = Encoding.ASCII.GetBytes("PNV1"), plain = Encoding.UTF8.GetBytes("secret ✓");
        byte[] ct = AesGcm.Encrypt(key, iv, aad, plain);
        Check(ct.Length == plain.Length + 16 && Encoding.UTF8.GetString(AesGcm.Decrypt(key, iv, aad, ct)) == "secret ✓", "AES-256-GCM: ciphertext || tag, decrypts back");
        ct[3] ^= 1;
        bool caught = false;
        try { AesGcm.Decrypt(key, iv, aad, ct); } catch (AesGcm.TagMismatch) { caught = true; }
        Check(caught, "AES-256-GCM: a changed byte is refused");
        using (var box = new KeyBox(key)) Check(box.Use(k => Bytes.Equal(k, key)), "KeyBox: holds the key and hands it out");
    }

    static void Argon()
    {
        var tag = Argon2.Hash(Enumerable.Repeat((byte)1, 32).ToArray(), Enumerable.Repeat((byte)2, 16).ToArray(),
            Enumerable.Repeat((byte)3, 8).ToArray(), Enumerable.Repeat((byte)4, 12).ToArray(), 3, 32, 4, 32);
        Check(Rand.Hex(tag) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", "Argon2id matches the RFC 9106 test vector");
        string pw = Rand.Hex(Encoding.UTF8.GetBytes("0123456789")), salt = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        Check(Rand.Hex(Argon2.Hash(Unhex(pw), Unhex(salt), 3, 65536, 4, 32)) == Java("argon", pw, salt, "3", "65536", "4"), "Argon2id (64 MiB, t=3, p=4) matches the Android code");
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
        Check(s.D != null && s.D.Contains("From Android ✓") && s.Img.Count == 2 && s.Img[1].StartsWith("ffeeddccbbaa9988 3145851 "), "Android → Linux: notes and both images (one spanning several chunks) read");
        bool wrong = false;
        try { using (var f = File.OpenRead(fromAndroid)) Transfer.Read(f, "1111111111", new Sink()); } catch (Transfer.WrongPin) { wrong = true; }
        Check(wrong, "Android → Linux: a wrong PIN is reported as a wrong PIN");

        string fromLinux = Path.Combine(work, "linux.pnt");
        var big = new byte[2 * 1024 * 1024 + 5]; new Random(3).NextBytes(big);
        var imgs = new Dictionary<string, byte[]> { { "0123456789abcdef", Encoding.UTF8.GetBytes("png-ish") }, { "fedcba7305918264", big } };
        using (var f = File.Create(fromLinux))
            Transfer.Write(f, "1357924680", Vault.ARGON, "{\"device\":\"box · Ubuntu\"}", "{\"v\":1,\"notes\":[{\"title\":\"From Linux ✓\"}]}", "[]", imgs.Keys.ToList(), id => imgs[id]);
        string got = Java("readpnt", fromLinux, "1357924680");
        Check(got.Contains("From Linux ✓") && got.Contains("image fedcba7305918264 2097157 " + Sha(big)) && got.Contains("read ok"), "Linux → Android: the Android code reads a Linux-made transfer file, images intact");
        Check(Java("readpnt", fromLinux, "0000000000") == "wrong pin", "Linux → Android: the Android code rejects a wrong PIN");

        // Transfer code (kdfType 3): both directions, a wrong or missing code is refused, and typing is forgiving.
        string code = Transfer.NewCode(), coded = Path.Combine(work, "coded.pnt");
        using (var f = File.Create(coded))
            Transfer.Write(f, "1357924680", code, Transfer.ARGON_TRANSFER, "{}", "{\"v\":1,\"notes\":[{\"title\":\"Coded ✓\"}]}", "[]", new List<string>(), id => null);
        Transfer.Header ch; using (var f = File.OpenRead(coded)) ch = Transfer.ReadHeader(f);
        Check(ch.NeedsCode && ch.MemKiB == 128 * 1024 && ch.Iterations == 4, "Transfer code: the header says a code is needed (Argon2id 128 MiB, t=4)");
        string got2 = Java("readpnt", coded, "1357924680", code);
        string other = Transfer.NewCode();
        Check(got2.Contains("Coded ✓") && got2.Contains("read ok") && Java("readpnt", coded, "1357924680", other) == "wrong pin" && !Java("readpnt", coded, "1357924680").Contains("read ok"),
            "Linux → Android: the Android code opens a coded file with PIN + code, not with a wrong code or the PIN alone");
        string fromAndroidCoded = Path.Combine(work, "android-coded.pnt");
        Java("writepnt", fromAndroidCoded, "2468013579", code);
        var cs = new Sink();
        using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", Transfer.NormalizeCode(code.ToLowerInvariant().Insert(8, " - ")), cs);
        bool wrongCode = false, noCode = false;
        try { using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", other, new Sink()); } catch (Transfer.WrongPin) { wrongCode = true; }
        try { using (var f = File.OpenRead(fromAndroidCoded)) Transfer.Read(f, "2468013579", new Sink()); } catch (IOException e) { noCode = !(e is Transfer.WrongPin); }
        Check(cs.D != null && cs.D.Contains("From Android ✓") && wrongCode && noCode, "Android → Linux: a coded Android file opens with PIN + code (typed in lowercase with spaces and a dash), not with a wrong code or none");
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
        var o = Json.Obj(json); // notes from a zip may come in a different order (Java uses a HashMap): compare them sorted
        var notes = ((object[])o["notes"]).Select(Json.Write).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var skipped = ((object[])o["skipped"]).Select(x => (string)x).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        return string.Join("|", notes) + "#" + string.Join("|", skipped);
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
            if (expected.ContainsKey(f.Name) && Canon(expected[f.Name]) == Canon(r.ToJson())) same++;
            else Console.WriteLine("   differs: " + f.Name + "\n   java: " + (expected.ContainsKey(f.Name) ? expected[f.Name] : "?") + "\n   c#:   " + r.ToJson());
        }
        Check(same == files.Count, "Importer gives the same notes as the Android app for all " + files.Count + " sample files");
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
        public string Wait(string id) { for (int i = 0; i < 1200; i++) { lock (this) if (Results.ContainsKey(id)) return Results[id]; signal.WaitOne(100); } return null; }
        public void SaveFile(string n, string m) { } public void PrintHtml(string t, string h) { } public void PickTransferFolder() { }
        public void SetTransferMode(bool on) { } public void ThemeChanged(string p) { } public void MoveApp() { } public void DeleteApp() { }
        public void FileOpApproved() { } public void Unlocked() { lock (this) Events.Add("unlocked"); } public void Relocked() { }
    }

    static Dictionary<string, object> Call(Vault v, FakeHost h, string method, string arg = "")
    {
        string id = "t" + (++seq);
        v.Call(id, method, arg);
        return Json.Obj(h.Wait(id));
    }

    static void VaultLifecycle()
    {
        string dir = Path.Combine(work, "data"), cache = Path.Combine(work, "cache");
        var h = new FakeHost();
        var v = new Vault(h, dir, cache);
        string pin = "4829103756", vf = Path.Combine(dir, "vault.bin");
        var st = Call(v, h, "status");
        Check(!Json.Bool(st, "setup") && st.ContainsKey("tpm") && !Json.Bool(st, "tpm"), "Vault: starts empty and reports no TPM (the page shows Reduced protection)");
        Check(Json.Bool(Call(v, h, "setup", "{\"pin\":\"" + pin + "\",\"data\":\"{\\\"v\\\":1,\\\"notes\\\":[]}\"}"), "ok"), "Vault: PIN created");
        byte[] raw = File.ReadAllBytes(vf);
        Check(raw[5] == Vault.MODE_PIN_ONLY && Bytes.GetInt(raw, 12) == 512 * 1024 && Bytes.GetInt(raw, 8) == 4, "Vault: PIN-only with the heavier Argon2id (512 MiB, t=4)");
        Check(!Encoding.Latin1.GetString(raw).Contains("notes"), "Vault: nothing readable in the file");
        Call(v, h, "lock");
        var bad = Call(v, h, "unlock", "0000000000");
        Check(Json.Str(bad, "error") == "wrong_pin" && Json.Int(bad, "left", -1) == 4, "Vault: wrong PIN refused and counted (4 tries left)");
        var good = Call(v, h, "unlock", pin);
        Check(Json.Bool(good, "ok") && Json.Str(good, "data") == "{\"v\":1,\"notes\":[]}" && Json.Int(good, "wrongSince", 0) == 1, "Vault: right PIN opens it and reports the wrong PIN since last time");
        Call(v, h, "save", "{\"v\":1,\"notes\":[{\"title\":\"secret ✓\"}]}");
        Call(v, h, "lock");
        Check(Json.Str(Call(v, h, "unlock", pin), "data", "").Contains("secret ✓"), "Vault: saved notes survive lock/unlock");
        Check(Json.Str(Call(v, h, "getLog"), "log", "").Contains("Wrong PIN entered"), "Vault: the wrong PIN logged while locked is in the activity log");

        // Data-key rotation: put two pictures in through a transfer from the Android code, keep a copy of vault.bin, change the PIN.
        string rd = Path.Combine(work, "rot"), rc = Path.Combine(work, "rotcache"), apnt = Path.Combine(work, "rot.pnt");
        Java("writepnt", apnt, pin);
        var rh = new FakeHost(); var rv = new Vault(rh, rd, rc);
        Check(rv.RestoreFrom(File.OpenRead(apnt), pin).IsOk && Json.Bool(Call(rv, rh, "unlock", pin), "ok"), "Rotation: a vault with two pictures (from an Android transfer file)");
        string img = Path.Combine(rd, "images", "ffeeddccbbaa9988.bin"), copy = Path.Combine(work, "old-vault.bin");
        File.Copy(Path.Combine(rd, "vault.bin"), copy);
        byte[] imgBefore = File.ReadAllBytes(img);
        Check(Json.Bool(Call(rv, rh, "changePin", "{\"old\":\"" + pin + "\",\"pin\":\"7305918264\"}"), "ok") && !Bytes.Equal(File.ReadAllBytes(img), imgBefore)
            && Json.Bool(Call(rv, rh, "getImage", "ffeeddccbbaa9988"), "ok") && Json.Str(Call(rv, rh, "getLog"), "log", "").Contains("PIN changed"),
            "Rotation: changing the PIN re-encrypts the pictures and the log; they still read back");
        // The attack it stops: the old vault.bin and the old PIN, next to the current pictures.
        string ad = Path.Combine(work, "attack"); Directory.CreateDirectory(Path.Combine(ad, "images"));
        File.Copy(copy, Path.Combine(ad, "vault.bin")); File.Copy(img, Path.Combine(ad, "images", "ffeeddccbbaa9988.bin"));
        var ah = new FakeHost(); var av = new Vault(ah, ad, Path.Combine(work, "attackcache"));
        Check(Json.Bool(Call(av, ah, "unlock", pin), "ok") && !Json.Bool(Call(av, ah, "getImage", "ffeeddccbbaa9988"), "ok"),
            "Rotation: an old vault.bin with the old PIN opens only its old notes, not the current pictures");
        // A crash after the switch, before the .new files moved in: the next unlock finishes it. A stray .new from before a switch is dropped.
        Call(rv, rh, "lock");
        File.Copy(img, img + ".new"); File.WriteAllBytes(img, new byte[64]);
        File.WriteAllBytes(Path.Combine(rd, "images", "00112233aabbccdd.bin.new"), Rand.Bytes(80));
        Check(Json.Bool(Call(rv, rh, "unlock", "7305918264"), "ok") && Json.Bool(Call(rv, rh, "getImage", "ffeeddccbbaa9988"), "ok") && Json.Bool(Call(rv, rh, "getImage", "00112233aabbccdd"), "ok")
            && Directory.GetFiles(Path.Combine(rd, "images"), "*.new").Length == 0,
            "Rotation: after a crash mid-rotation, unlock completes it (a .new that opens moves in) or discards it (one that doesn't)");

        // Backup: pictures and clips, under the heavy KDF, read back before it's offered; restoring it keeps the file.
        string wav = Path.Combine(work, "voice.wav"); File.WriteAllBytes(wav, TestWav());
        rv.AddMedia(new List<string> { wav });
        Call(rv, rh, "status"); // one worker queue: the clip is stored when this returns
        string clipId; lock (rh) clipId = System.Text.RegularExpressions.Regex.Match(string.Join("\n", rh.Events), "__mediaAdded \\[\\{\"id\":\"([0-9a-f]{16})").Groups[1].Value;
        byte[] clip = rv.ReadMediaAsync(clipId).Result;
        var bk = Call(rv, rh, "prepareTransfer", "{\"pin\":\"7305918264\",\"backup\":true}");
        string bkFile = Path.Combine(work, "backup.pnt");
        File.Copy(Path.Combine(rc, "transfer", "transfer.pnt"), bkFile);
        Transfer.Header bh; using (var f = File.OpenRead(bkFile)) bh = Transfer.ReadHeader(f);
        Check(Json.Bool(bk, "ok") && Json.Int(bk, "images", 0) == 2 && Json.Int(bk, "clips", 0) == 1 && bh.MemKiB == 512 * 1024 && Java("readpnt", bkFile, "7305918264").Contains("read ok"),
            "Backup: two pictures and the clip, under the heavy KDF (512 MiB); the Android code still reads it, skipping the clip");
        var bh2 = new FakeHost(); var bv = new Vault(bh2, Path.Combine(work, "restored"), Path.Combine(work, "restoredcache"));
        bv.TransferPicked(bkFile); Call(bv, bh2, "status");
        var br = Call(bv, bh2, "restoreTransfer", "7305918264");
        Check(Json.Bool(br, "ok") && Json.Bool(br, "backup") && Json.Int(br, "images", 0) == 2 && Json.Int(br, "media", 0) == 1 && !Json.Bool(br, "deleted") && File.Exists(bkFile)
            && clip != null && Bytes.Equal(bv.ReadMediaAsync(clipId).Result ?? new byte[0], clip), "Backup: restores the pictures and the clip on another computer, and keeps the backup file");

        Check(Json.Bool(Call(v, h, "changePin", "{\"old\":\"" + pin + "\",\"pin\":\"7305918264\"}"), "ok"), "Vault: PIN changed");
        pin = "7305918264";
        var prep = Call(v, h, "prepareTransfer", pin);
        string pnt = Path.Combine(cache, "transfer", "transfer.pnt");
        Check(Json.Bool(prep, "ok") && Java("readpnt", pnt, pin).Contains("secret ✓"), "Linux → Android: the Android code opens this vault's transfer file with the PIN");

        // Restore it into a second, empty vault (another computer).
        string dir2 = Path.Combine(work, "data2");
        var h2 = new FakeHost();
        var v2 = new Vault(h2, dir2, Path.Combine(work, "cache2"));
        var r = v2.RestoreFrom(File.OpenRead(pnt), pin);
        Check(r.IsOk && Json.Str(Call(v2, h2, "unlock", pin), "data", "").Contains("secret ✓"), "Transfer: restored on another computer, opens with the same PIN");
        Check(File.Exists(vf), "Transfer: the notes stay on the first computer too");

        var pc = Call(v, h, "prepareTransfer", "{\"pin\":\"" + pin + "\",\"code\":true}");
        string shown = Json.Str(pc, "code", "");
        var v3 = new Vault(new FakeHost(), Path.Combine(work, "data3"), Path.Combine(work, "cache3"));
        bool noCode = !v3.RestoreFrom(File.OpenRead(pnt), pin).IsOk;
        var r3 = v3.RestoreFrom(File.OpenRead(pnt), pin, Transfer.NormalizeCode(shown));
        Check(Json.Bool(pc, "ok") && shown.Length == 19 && shown[4] == (char)45 && noCode && r3.IsOk, "Transfer code: the vault makes a coded file and shows the code once (" + shown.Substring(0, 4) + "-…); it restores with PIN + code, not with the PIN alone");

        Check(Json.Bool(Call(v, h, "setDuress", "{\"pin\":\"" + pin + "\",\"duress\":\"1112223334\"}"), "ok"), "Vault: emergency erase PIN set");
        Call(v, h, "lock");
        Check(Json.Str(Call(v, h, "unlock", "1112223334"), "error") == "reset" && !File.Exists(vf), "Vault: the emergency erase PIN erases everything");
    }

    static byte[] A(string s) { return Encoding.ASCII.GetBytes(s); }
    static byte[] TestWav() { return Bytes.Concat(A("RIFF"), BitConverter.GetBytes(4 + 24 + 30 + 16), A("WAVE"), A("fmt "), BitConverter.GetBytes(16), new byte[] { 1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0 }, A("LIST"), BitConverter.GetBytes(22), A("INFOIART"), BitConverter.GetBytes(10), A("secret-ar\0"), A("data"), BitConverter.GetBytes(8), new byte[8]); }

    static void CleanStart()
    {
        var fixedEnv = StartEnv.Fixed();
        var clean = new System.Collections.Hashtable { { "HOME", "/home/u" }, { "PATH", "/usr/bin" }, { "WAYLAND_DISPLAY", "wayland-0" }, { "XDG_RUNTIME_DIR", "/run/user/1000" }, { "LC_ALL", "C" } };
        foreach (var kv in fixedEnv) clean[kv.Key] = kv.Value;
        Check(!StartEnv.NeedsRestart(clean, fixedEnv), "Clean start: the restarted copy's environment passes (no restart loop)");
        string[] attacks = { "LD_PRELOAD", "GTK_IM_MODULE_FILE", "IBUS_ADDRESS", "XMODIFIERS", "LIBGL_DRIVERS_PATH", "__EGL_VENDOR_LIBRARY_DIRS", "VK_ICD_FILENAMES",
            "GCONV_PATH", "FONTCONFIG_FILE", "WEBKIT_INSPECTOR_SERVER", "DOTNET_STARTUP_HOOKS", "GST_PLUGIN_PATH", "GIO_EXTRA_MODULES", "QT_PLUGIN_PATH" };
        int caught = 0;
        foreach (var a in attacks) { var e = (System.Collections.Hashtable)clean.Clone(); e[a] = "/tmp/evil"; if (StartEnv.NeedsRestart(e, fixedEnv)) caught++; }
        var ibus = (System.Collections.Hashtable)clean.Clone(); ibus["GTK_IM_MODULE"] = "ibus";
        Check(caught == attacks.Length && StartEnv.NeedsRestart(ibus, fixedEnv), "Clean start: all " + attacks.Length + " code-loading variables from the review force a clean restart, and so does a changed GTK_IM_MODULE");
    }

    static void LinuxOnly()
    {
        if (!OperatingSystem.IsLinux()) { Console.WriteLine("SKIP permissions, disk and swap checks: Linux only"); return; }
        string d = Path.Combine(work, "perm"), f = Path.Combine(d, "x");
        Directory.CreateDirectory(d); File.WriteAllText(f, "x");
        AppGuard.ProtectDir(d); AppGuard.ProtectFile(f);
        Check(File.GetUnixFileMode(d) == (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute) && File.GetUnixFileMode(f) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "Files: folders 0700, files 0600");
        var pc = PcCheck.Status();
        Check(new[] { "on", "off", "unknown" }.Contains((string)pc["disk"]) && new[] { "none", "safe", "plain", "unknown" }.Contains((string)pc["swap"]), "PC check: disk " + pc["disk"] + ", swap " + pc["swap"]);
    }
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace LocalNote
{
    /// <summary>How the PIN is stretched into a key. Stored in the vault header.</summary>
    sealed class Kdf
    {
        public readonly int Type, Iterations, MemKiB, Lanes, PinLength;
        public Kdf(int type, int iterations, int memKiB, int lanes, int pinLength) { Type = type; Iterations = iterations; MemKiB = memKiB; Lanes = lanes; PinLength = pinLength; }
        public bool Legacy { get { return Type != Vault.KDF_ARGON2ID || PinLength != Vault.PIN_LENGTH; } }
    }

    /// <summary>What the vault needs from the window.</summary>
    interface IHost
    {
        void Notify(string fn, params object[] args);
        void SaveFile(string name, string mime);
        void PrintHtml(string title, string html);
        void PickTransferFolder();
        void SetTransferMode(bool on);
        void ThemeChanged(string pref);
        void MoveApp();
        void DeleteApp();
        void FileOpApproved();
        void Unlocked();
        /// <summary>The vault locked after being unlocked: the PIN and notes may linger in this process's memory.</summary>
        void Relocked();
    }

    /// <summary>
    /// Encrypted note storage: the Windows port of the Android Vault.java, same file format.
    ///   vault.bin = "PNV1" | 2 | keyMode | kdfType | pinLength | iterations(4) | memoryKiB(4) | lanes(1) | salt(16) | wrapLen(2) | wrapped | iv(12) | body
    /// - A random 256-bit data key encrypts the notes (AES-256-GCM, header as associated data).
    /// - The data key is encrypted with a key derived from the PIN (Argon2id), and that result is encrypted again
    ///   by an RSA key inside this PC's TPM (keyMode 2). The TPM key itself needs an authorisation value derived
    ///   from the PIN, so every guess has to go through the TPM, which rate-limits and locks out wrong guesses.
    /// So the file is useless on any other PC, and on this PC it still needs the PIN.
    /// </summary>
    sealed class Vault
    {
        static readonly byte[] MAGIC = Encoding.ASCII.GetBytes("PNV1"), IMG_MAGIC = Encoding.ASCII.GetBytes("PNI1"), MEDIA_MAGIC = Encoding.ASCII.GetBytes("PNM1"), LOG_MAGIC = Encoding.ASCII.GetBytes("PNL1");
        /// <summary>The log's TPM key, one per data folder: Tpm.Create overwrites by name, so a shared name let a second vault clobber it.</summary>
        internal readonly string LogKeyName;
        const int MAX_LOG = 300;
        public const int PIN_LENGTH = 10, KDF_PBKDF2 = 1, KDF_ARGON2ID = 2;
        const int ARGON_T = 3, ARGON_M_KIB = 65536, ARGON_P = 4;
        const int FREE_ATTEMPTS = 5;
        const long BASE_LOCKOUT_MS = 30000L, MAX_LOCKOUT_MS = 15 * 60000L;
        public const int MODE_PIN_ONLY = 0, MODE_TPM = 2;
        public static readonly Kdf ARGON = new Kdf(KDF_ARGON2ID, ARGON_T, ARGON_M_KIB, ARGON_P, PIN_LENGTH);
        /// <summary>
        /// Without a TPM nothing rate-limits guesses at a copy of the files, so each guess is made 8x the memory and about
        /// 10x the time (about 1 s on a 2020s PC, 512 MiB). Older PIN-only vaults move to it at their next unlock.
        /// </summary>
        public static readonly Kdf ARGON_NO_TPM = new Kdf(KDF_ARGON2ID, 4, 512 * 1024, ARGON_P, PIN_LENGTH);
        public const int IDLE_DEFAULT_MIN = 5, IDLE_MAX_MIN = 15;
        static readonly byte[] DURESS_MAGIC = Encoding.ASCII.GetBytes("PND1");

        readonly IHost host;
        public readonly string Dir;
        readonly string file, tmp, imgDir, mainLogFile, logFile, logKeyFile, prefsFile, transferDir, duressFile;
        string transferFile, restorePath;
        bool transferIsBackup, restoredBackup;
        Transfer.Header restoreHeader;
        readonly BlockingCollection<Action> queue = new BlockingCollection<Action>();
        byte[] logKey;
        volatile int idleMin;

        // Held only while unlocked.
        KeyBox box; // the data key, encrypted in memory (see KeyBox)
        byte[] header;
        volatile string pendingImport;
        Exporter.Output pendingExport;

        sealed class Parsed { public byte[] Header, Salt, Wrapped, Iv, Body; public int Mode; public Kdf Kdf; }
        sealed class Wrapped { public int Mode; public byte[] Blob; public Kdf Kdf; }
        sealed class WrongPinException : Exception { }
        sealed class KeystoreException : Exception { public readonly string Code; public KeystoreException(string code) { Code = code; } }

        public Vault(IHost host, string dataDir, string cacheDir)
        {
            this.host = host;
            Dir = dataDir;
            using (var sha = SHA256.Create()) LogKeyName = "LocalNote-log-" + Rand.Hex(sha.ComputeHash(Encoding.UTF8.GetBytes(Path.GetFullPath(dataDir).TrimEnd('\\').ToLowerInvariant()))).Substring(0, 16);
            Directory.CreateDirectory(dataDir);
            file = Path.Combine(dataDir, "vault.bin"); tmp = Path.Combine(dataDir, "vault.tmp");
            imgDir = Path.Combine(dataDir, "images");
            mainLogFile = Path.Combine(dataDir, "logmain.bin"); // the real log, encrypted with the data key (needs the PIN)
            logFile = Path.Combine(dataDir, "log.bin");         // pending: events logged while locked, under the no-PIN TPM key
            logKeyFile = Path.Combine(dataDir, "logkey.bin"); prefsFile = Path.Combine(dataDir, "prefs.json");
            duressFile = Path.Combine(dataDir, "duress.bin");
            transferDir = Path.Combine(cacheDir, "transfer");
            idleMin = ClampIdle(Json.Int(Prefs(), "idleMin", IDLE_DEFAULT_MIN));
            try { new DirectoryInfo(dataDir).Attributes |= FileAttributes.NotContentIndexed; } catch { } // keep Windows Search out (the files are ciphertext, but their names and sizes needn't be indexed)
            DeleteTransferFiles();
            var worker = new Thread(() => { foreach (var a in queue.GetConsumingEnumerable()) a(); }) { IsBackground = true, Name = "vault" };
            worker.Start();
        }

        public void Post(Action a) { queue.Add(a); }

        // ---------------------------------------------------------------- bridge

        public void Call(string id, string method, string arg)
        {
            Post(() =>
            {
                string result;
                try { result = Dispatch(method, arg ?? "").ToString(); }
                catch (KeystoreException e) { result = JObj.Err(e.Code).ToString(); }
                catch (Exception) { result = "{\"ok\":false,\"error\":\"internal\"}"; }
                host.Notify("__resolve", id, result);
            });
        }

        public bool HasVault { get { return File.Exists(file); } }
        public bool Unlocked { get { return box != null; } }

        /// <summary>Minutes without physical input before the app locks. Capped, so a tampered prefs file can't switch the idle lock off.</summary>
        public int IdleMinutes { get { return idleMin; } }
        static int ClampIdle(int m) { return Math.Max(1, Math.Min(IDLE_MAX_MIN, m)); }

        T Key<T>(Func<byte[], T> f) { if (box == null) throw new InvalidOperationException("locked"); return box.Use(f); }

        public string ThemePref() { var t = Json.Str(Prefs(), "theme", "system"); return t == "light" || t == "dark" ? t : "system"; }

        public void SetTheme(string t)
        {
            if (t != "light" && t != "dark" && t != "system") return;
            Post(() => { var p = Prefs(); p["theme"] = t; SavePrefs(p); });
            host.ThemeChanged(t);
        }

        /// <summary>Reads chosen files (Word/Text/zip) and parses them in memory.</summary>
        public void ImportItems(IList<string> paths, string text, string subject)
        {
            Post(() =>
            {
                var r = new Importer.Result();
                foreach (var p in paths)
                {
                    string name = Path.GetFileName(p);
                    try
                    {
                        var fi = new FileInfo(p);
                        if (fi.Length > Importer.MAX_FILE_BYTES) r.Skipped.Add(name + " — too large");
                        else Importer.ParseFile(name, File.ReadAllBytes(p), r);
                    }
                    catch (Exception) { r.Skipped.Add(name + " — couldn't be opened"); }
                }
                if (paths.Count == 0 && text != null && text.Trim().Length > 0) Importer.ParseSharedText(subject, text, r);
                if (r.Notes.Count == 0 && r.Skipped.Count == 0) return;
                pendingImport = r.ToJson();
                host.Notify("__importPending");
            });
        }

        public void LockAsync() { Post(() => { if (LockNow()) host.Relocked(); }); }

        /// <summary>Drops the key. True if it was unlocked.</summary>
        bool LockNow()
        {
            bool was = box != null;
            if (box != null) box.Dispose();
            box = null; header = null;
            DeleteTransferFiles();
            host.SetTransferMode(false);
            return was;
        }

        void DeleteTransferFiles()
        {
            try { if (Directory.Exists(transferDir)) foreach (var f in Directory.GetFiles(transferDir)) File.Delete(f); } catch { }
            transferFile = null;
        }

        JObj Dispatch(string method, string arg)
        {
            switch (method)
            {
                case "status":
                    {
                        int pinLength = PIN_LENGTH; bool legacy = false, tpm;
                        if (File.Exists(file))
                        {
                            tpm = true; // unknown: don't cry wolf
                            try { var hp = Parse(File.ReadAllBytes(file)); pinLength = hp.Kdf.PinLength; legacy = hp.Kdf.Legacy; tpm = hp.Mode == MODE_TPM; } catch { }
                        }
                        else tpm = Tpm.Available();
                        return JObj.Ok().Put("setup", File.Exists(file)).Put("wait", WaitSeconds()).Put("unlocked", box != null)
                            .Put("pinLength", pinLength).Put("legacy", legacy).Put("newPinLength", PIN_LENGTH).Put("tpm", tpm);
                    }
                case "setup":
                    {
                        var a = Json.Obj(arg);
                        string pin = Json.Str(a, "pin");
                        if (!ValidNewPin(pin)) return JObj.Err("bad_pin");
                        if (WeakPin(pin)) return JObj.Err("weak_pin");
                        if (File.Exists(file)) return JObj.Err("exists");
                        Create(pin, Encoding.UTF8.GetBytes(Json.Str(a, "data", "")), null, "PIN created");
                        return JObj.Ok();
                    }
                case "unlock": return Unlock(arg);
                case "verify": return Verify(arg);
                case "save":
                    if (box == null || header == null) return JObj.Err("locked");
                    WriteBody(Encoding.UTF8.GetBytes(arg));
                    return JObj.Ok();
                case "changePin":
                    {
                        var a = Json.Obj(arg);
                        return ChangePin(Json.Str(a, "old"), Json.Str(a, "pin"));
                    }
                case "upgradePin": return UpgradePin(arg);
                // ----- Windows only
                case "setIdle":
                    {
                        if (box == null) return JObj.Err("locked");
                        int m; if (!int.TryParse(arg, out m) || m != ClampIdle(m)) return JObj.Err("bad_value");
                        var pr = Prefs(); pr["idleMin"] = m; SavePrefs(pr); idleMin = m;
                        return JObj.Ok();
                    }
                case "setDuress":
                    {
                        var a = Json.Obj(arg);
                        return SetDuress(Json.Str(a, "pin"), Json.Str(a, "duress"));
                    }
                case "clearDuress":
                    if (box == null) return JObj.Err("locked");
                    if (File.Exists(duressFile)) { AppGuard.DataWrite(Dir, () => File.Delete(duressFile)); Log("Emergency erase PIN turned off"); }
                    return JObj.Ok();
                case "prepareTransfer": return PrepareTransfer(arg);
                case "usbSend":
                    {
                        if (box == null) return JObj.Err("locked");
                        if (transferFile == null || !File.Exists(transferFile)) return JObj.Err("no_package");
                        string status = PhoneLink.SendToPhone(transferFile, TransferName());
                        if (status == "ok") Log("Copied to a phone over USB");
                        return status == "ok" ? JObj.Ok() : JObj.Err(status);
                    }
                case "saveTransfer":
                    if (box == null) return JObj.Err("locked");
                    if (transferFile == null || !File.Exists(transferFile)) return JObj.Err("no_package");
                    host.PickTransferFolder();
                    return JObj.Ok();
                case "endTransfer":
                    DeleteTransferFiles();
                    host.SetTransferMode(false);
                    return JObj.Ok();
                case "restoreTransfer": return RestoreTransfer(arg);
                case "findOnPhone":
                    {
                        string got = PhoneLink.FetchNewestTransfer(transferDir);
                        if (got == null || got.StartsWith("!")) return JObj.Err(got == null ? "none" : got.Substring(1));
                        TransferPickedNow(got, Path.GetFileName(got));
                        return JObj.Ok();
                    }
                case "lock": if (LockNow()) host.Relocked(); return JObj.Ok();
                case "erase": Erase(); return JObj.Ok();
                case "takeImport":
                    {
                        if (box == null) return JObj.Err("locked");
                        string p = pendingImport; pendingImport = null;
                        return JObj.Ok().Put("import", p ?? "");
                    }
                case "info":
                    {
                        long imgBytes = 0; int imgCount = 0;
                        foreach (var f in ImageFiles()) { imgBytes += new FileInfo(f).Length; imgCount++; }
                        Kdf cur = null;
                        try { if (header != null) cur = Parse(File.ReadAllBytes(file)).Kdf; } catch { }
                        return JObj.Ok().Put("bytes", File.Exists(file) ? new FileInfo(file).Length : 0).Put("hardware", header != null && header[5] == MODE_TPM)
                            .Put("kdf", cur == null ? "" : cur.Type == KDF_ARGON2ID ? "Argon2id" : "PBKDF2")
                            .Put("imgBytes", imgBytes).Put("imgCount", imgCount).Put("device", Device())
                            .Put("idleMin", idleMin).Put("duress", File.Exists(duressFile)).Put("pc", PcCheck.Status());
                    }
                case "getImage":
                    {
                        if (box == null) return JObj.Err("locked");
                        byte[] img = ReadImage(arg);
                        string mime = img.Length > 1 && img[0] == 0x89 && img[1] == 'P' ? "image/png" : "image/jpeg";
                        return JObj.Ok().Put("data", "data:" + mime + ";base64," + Convert.ToBase64String(img));
                    }
                case "imageInfo":
                    {
                        if (box == null) return JObj.Err("locked");
                        var sb = new StringBuilder("{");
                        foreach (var f in ImageFiles())
                        {
                            if (sb.Length > 1) sb.Append(',');
                            sb.Append('"').Append(Path.GetFileNameWithoutExtension(f)).Append("\":").Append(new FileInfo(f).Length);
                        }
                        return JObj.Ok().Put("sizes", sb.Append('}').ToString());
                    }
                case "gcImages":
                    {
                        // Deletes image files no page refers to any more. The page sends every id still in use.
                        if (box == null) return JObj.Err("locked");
                        var keep = new HashSet<string>(arg.Split(',').Select(s => s.Trim()).Where(ValidImageId));
                        int deleted = 0;
                        DateTime cutoff = DateTime.UtcNow.AddMinutes(-10); // never touch images added in the last 10 minutes
                        var doomed = ImageFiles().Where(f => !keep.Contains(Path.GetFileNameWithoutExtension(f)) && File.GetLastWriteTimeUtc(f) < cutoff).ToList();
                        if (doomed.Count > 0) AppGuard.DataWrite(Dir, () => { foreach (var f in doomed) { try { File.Delete(f); deleted++; } catch { } } });
                        return JObj.Ok().Put("deleted", deleted);
                    }
                case "getLog":
                    if (box == null) return JObj.Err("locked");
                    return JObj.Ok().Put("log", Json.Write(AllLog()));
                case "clearLog":
                    if (box == null) return JObj.Err("locked");
                    WriteMainLog(new List<object>()); ClearPending();
                    Log("Activity log cleared");
                    return JObj.Ok();
                case "logEvent":
                    {
                        if (box == null) return JObj.Err("locked");
                        string e = Regex.Replace(arg, "[\\x00-\\x1f]", " ").Trim();
                        if (e.Length > 0) Log(e.Length > 100 ? e.Substring(0, 100) : e);
                        return JObj.Ok();
                    }
                case "export":
                    {
                        if (box == null) return JObj.Err("locked");
                        pendingExport = Exporter.Build(Json.Obj(arg), ReadImage);
                        host.SaveFile(pendingExport.Name, pendingExport.Mime);
                        return JObj.Ok().Put("name", pendingExport.Name);
                    }
                case "printPdf":
                    {
                        if (box == null) return JObj.Err("locked");
                        var a = Json.Obj(arg);
                        int count = Json.Int(a, "count", 1);
                        host.PrintHtml(Exporter.SafeName(Json.Str(a, "title", "")), Json.Str(a, "html", ""));
                        Log("PDF export opened (" + count + (count == 1 ? " page)" : " pages)"));
                        return JObj.Ok();
                    }
                // ----- Windows only
                case "moveApp":
                case "deleteApp":
                    {
                        if (box == null) return JObj.Err("locked");
                        var v = Verify(arg);
                        if (!v.IsOk) return v;
                        Log(method == "moveApp" ? "Move app approved with PIN" : "Delete app approved with PIN");
                        if (method == "moveApp") host.MoveApp(); else host.DeleteApp();
                        return JObj.Ok();
                    }
                case "approveFileOp":
                    {
                        // Explorer asked to move or delete the app (see CopyHook). Works while locked.
                        if (File.Exists(file))
                        {
                            var v = CheckPin(arg);
                            if (!v.IsOk) return v;
                        }
                        host.FileOpApproved();
                        return JObj.Ok();
                    }
                default: return JObj.Err("unknown");
            }
        }

        // ---------------------------------------------------------------- operations

        /// <summary>Creates a new vault. key may be given (restoring a transfer, whose images already use it).</summary>
        void Create(string pin, byte[] plain, byte[] givenKey, string logEvent)
        {
            byte[] key = givenKey != null ? (byte[])givenKey.Clone() : Rand.Bytes(32);
            string oldTpmKey = null;
            try { if (File.Exists(file)) oldTpmKey = TpmKeyName(Parse(File.ReadAllBytes(file))); } catch { }
            LockNow();
            byte[] salt = Rand.Bytes(16);
            Wrapped w;
            try { w = Wrap(pin, salt, key); box = new KeyBox(key); }
            finally { Bytes.Wipe(key); }
            header = BuildHeader(salt, w);
            WriteBody(plain);
            if (oldTpmKey != null) TryDeleteTpmKey(oldTpmKey);
            ResetFailures();
            if (logEvent != null) Log(logEvent);
        }

        /// <summary>Opens the data key with the PIN. Throws WrongPinException or KeystoreException.</summary>
        byte[] Open(string pin, Parsed p)
        {
            byte[] pinKey = Derive(pin, p.Salt, p.Kdf);
            try
            {
                byte[] inner;
                if (p.Mode == MODE_TPM)
                {
                    string name; byte[] rsa; SplitTpmBlob(p.Wrapped, out name, out rsa);
                    try { inner = Tpm.Decrypt(name, TpmAuth(pinKey), rsa); }
                    catch (Tpm.TpmException e)
                    {
                        if (e.AuthFailed) throw new WrongPinException();
                        throw new KeystoreException(e.LockedOut ? "tpm_locked" : "keystore");
                    }
                }
                else if (p.Mode == MODE_PIN_ONLY) inner = p.Wrapped;
                else if (p.Mode == 3) throw new KeystoreException("hello_vault"); // locked with Windows Hello by 0.6.0 (withdrawn in 0.7.0): left untouched
                else throw new KeystoreException("keystore"); // e.g. an Android-keystore vault copied over by hand
                try { return AesGcm.Decrypt(pinKey, Bytes.Slice(inner, 0, 12), MAGIC, inner, 12); }
                catch (AesGcm.TagMismatch) { throw new WrongPinException(); }
            }
            finally { Bytes.Wipe(pinKey); }
        }

        JObj Unlock(string pin)
        {
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            if (!File.Exists(file)) return JObj.Err("no_vault");
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return JObj.Err("bad_pin");
            if (IsDuress(pin)) { DuressWipe(); return JObj.Err("reset"); } // checked first, so it never reaches the TPM, and even during a wrong-PIN wait (someone may have run one up first)
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            byte[] key, plain;
            try { key = Open(pin, p); }
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { return JObj.Err(e.Code); }
            try
            {
                plain = DecryptBody(key, p);
                LockNow();
                box = new KeyBox(key); header = p.Header;
            }
            finally { Bytes.Wipe(key); }
            try { FinishRotation(); } catch { } // completes or discards a key rotation interrupted by a crash
            ResetFailures();
            if (p.Mode == MODE_PIN_ONLY && !p.Kdf.Legacy && Weaker(p.Kdf, ARGON_NO_TPM) && !Tpm.Available()) StrengthenNoTpm(pin, p);
            // Since the last unlock: when it was, and how many wrong PINs were entered. A PIN stolen and used shows up here.
            long last = 0; int wrong = 0;
            foreach (var o in AllLog())
            {
                var en = o as Dictionary<string, object>; string ev = Json.Str(en, "e", "");
                if (ev == "Unlocked") { last = Convert.ToInt64(en["t"]); wrong = 0; }
                else if (ev.StartsWith("Wrong PIN entered")) wrong++;
            }
            Log("Unlocked");
            host.Unlocked();
            return JObj.Ok().Put("data", Encoding.UTF8.GetString(plain)).Put("upgrade", p.Kdf.Legacy).Put("last", last).Put("wrongSince", wrong);
        }

        static bool Weaker(Kdf a, Kdf b) { return a.MemKiB < b.MemKiB || (a.MemKiB == b.MemKiB && a.Iterations < b.Iterations); }

        /// <summary>
        /// Moves a PIN-only vault (no TPM) to ARGON_NO_TPM. Backs vault.bin up first, checks the new file opens with the
        /// same PIN, and only then deletes the backup (left behind, it would keep the weaker wrapping for an attacker to use).
        /// On any failure the backup goes back and nothing changes.
        /// </summary>
        void StrengthenNoTpm(string pin, Parsed old)
        {
            string bak = file + ".bak";
            try
            {
                Commit(bak, File.ReadAllBytes(file));
                Rewrap(pin, false);
                byte[] k = Open(pin, Parse(File.ReadAllBytes(file)));
                bool same = Key(d => Bytes.Equal(k, d));
                Bytes.Wipe(k);
                if (!same) throw new IOException("check failed");
                AppGuard.DataWrite(Dir, () => File.Delete(bak));
                Log("Protection strengthened (no TPM): Argon2id " + (ARGON_NO_TPM.MemKiB / 1024) + " MiB");
            }
            catch
            {
                try { if (File.Exists(bak)) AppGuard.DataWrite(Dir, () => { AppGuard.ReplaceFile(bak, file); AppGuard.ProtectFile(file); }); } catch { }
                header = old.Header;
            }
        }

        // ---------------------------------------------------------------- data-key rotation

        /// <summary>
        /// Gives the vault a new data key under the new PIN. Re-wrapping alone left the old key in place, so an old copy of
        /// vault.bin plus the old PIN still opened the current pictures, log and notes (on Android and PIN-only vaults; with a TPM
        /// the old TPM key is deleted). Crash-safe: every blob and the log are first written under the new key as "*.new" beside
        /// the originals; vault.bin is then replaced in one rename (the switch); only then do the .new files move into place.
        /// FinishRotation at each unlock completes or discards an interrupted rotation, whichever matches the key now in vault.bin.
        /// </summary>
        void RotateKey(string newPin, byte[] salt, byte[] plain)
        {
            byte[] newKey = Rand.Bytes(32);
            bool switched = false;
            try
            {
                DeleteTransferFiles(); // made under the old key
                foreach (var f in ImageFiles())
                {
                    byte[] all = File.ReadAllBytes(f), magic = Bytes.Slice(all, 0, 4), aad = Bytes.Concat(magic, Encoding.ASCII.GetBytes(Path.GetFileNameWithoutExtension(f)));
                    byte[] blob = Key(k => AesGcm.Decrypt(k, Bytes.Slice(all, 4, 12), aad, all, 16));
                    byte[] iv = Rand.Bytes(12);
                    try { Commit(f + ".new", Bytes.Concat(magic, iv, AesGcm.Encrypt(newKey, iv, aad, blob))); }
                    finally { Bytes.Wipe(blob); }
                }
                WriteLogFile(mainLogFile + ".new", newKey, ReadMainLog());
                byte[] newHeader = BuildHeader(salt, Wrap(newPin, salt, newKey)), bodyIv = Rand.Bytes(12);
                Commit(file, Bytes.Concat(newHeader, bodyIv, AesGcm.Encrypt(newKey, bodyIv, newHeader, PadBody(plain)))); // the switch
                switched = true;
                header = newHeader;
                box.Dispose(); box = new KeyBox(newKey);
            }
            catch
            {
                if (!switched) FinishRotation(); // the .new files don't open with the old key and are deleted; after the switch the next unlock completes it
                throw;
            }
            finally { Bytes.Wipe(newKey); }
            FinishRotation();
        }

        /// <summary>Moves into place every "*.new" file that opens with the current key and deletes the rest. Needs unlock.</summary>
        void FinishRotation()
        {
            var pending = new List<string>();
            if (Directory.Exists(imgDir)) pending.AddRange(Directory.GetFiles(imgDir, "*.bin.new"));
            if (File.Exists(mainLogFile + ".new")) pending.Add(mainLogFile + ".new");
            foreach (var nf in pending)
            {
                string target = nf.Substring(0, nf.Length - 4);
                bool opens = false;
                try
                {
                    byte[] all = File.ReadAllBytes(nf);
                    bool isLog = nf == mainLogFile + ".new";
                    byte[] aad = isLog ? LOG_MAGIC : Bytes.Concat(Bytes.Slice(all, 0, 4), Encoding.ASCII.GetBytes(Path.GetFileNameWithoutExtension(target)));
                    if (all.Length >= 32 && (isLog || ValidImageId(Path.GetFileNameWithoutExtension(target))))
                        opens = Key(k => { Bytes.Wipe(AesGcm.Decrypt(k, Bytes.Slice(all, 4, 12), aad, all, 16)); return true; });
                }
                catch { }
                AppGuard.DataWrite(Dir, () =>
                {
                    if (opens) { AppGuard.ReplaceFile(nf, target); AppGuard.ProtectFile(target); }
                    else try { File.Delete(nf); } catch { }
                });
            }
        }

        // ---------------------------------------------------------------- emergency erase (duress) PIN

        /// <summary>
        /// duress.bin = "PND1" | salt(16) | HMAC-SHA256(Argon2id(duress PIN, salt), label). Its own salt, so it survives
        /// rewrapping. Cracking it offline gives only the duress PIN, never the real one.
        /// </summary>
        static byte[] DuressTag(string pin, byte[] salt)
        {
            byte[] k = Derive(pin, salt, ARGON);
            try { using (var h = new HMACSHA256(k)) return h.ComputeHash(Encoding.ASCII.GetBytes("LocalNote duress v1")); }
            finally { Bytes.Wipe(k); }
        }

        bool IsDuress(string pin)
        {
            try
            {
                if (!File.Exists(duressFile)) return false;
                byte[] d = File.ReadAllBytes(duressFile);
                if (d.Length != 52 || !Bytes.StartsWith(d, DURESS_MAGIC)) return false;
                return Bytes.Equal(DuressTag(pin, Bytes.Slice(d, 4, 16)), Bytes.Slice(d, 20, 32));
            }
            catch { return false; }
        }

        /// <summary>The duress PIN was entered: delete everything as if the app had never been set up (no log entry either).</summary>
        void DuressWipe()
        {
            EraseEverything();
            try { AppGuard.DataWrite(Dir, () => File.Delete(duressFile)); } catch { }
        }

        /// <summary>Sets the emergency erase PIN. It must be a full new PIN at least 3 digits away from the real one, so a typo can't erase the notes.</summary>
        JObj SetDuress(string pin, string duress)
        {
            if (box == null) return JObj.Err("locked");
            if (!ValidNewPin(duress) || pin == null) return JObj.Err("bad_pin");
            if (WeakPin(duress)) return JObj.Err("weak_pin");
            var v = Verify(pin);
            if (!v.IsOk) return v;
            int diff = 0;
            for (int i = 0; i < duress.Length; i++) if (i >= pin.Length || pin[i] != duress[i]) diff++;
            if (pin.Length == duress.Length && diff < 3) return JObj.Err("too_close");
            byte[] salt = Rand.Bytes(16);
            Commit(duressFile, Bytes.Concat(DURESS_MAGIC, salt, DuressTag(duress, salt)));
            Log("Emergency erase PIN turned on");
            return JObj.Ok();
        }

        /// <summary>Checks the PIN without unlocking (used to approve moving or deleting the app from Explorer).</summary>
        JObj CheckPin(string pin)
        {
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return Failure();
            try { Bytes.Wipe(Open(pin, p)); }
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { return JObj.Err(e.Code); }
            ResetFailures();
            return JObj.Ok();
        }

        JObj Verify(string pin)
        {
            if (box == null) return JObj.Err("locked");
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return Failure();
            try
            {
                byte[] k = Open(pin, p);
                bool same = Key(d => Bytes.Equal(k, d));
                Bytes.Wipe(k);
                if (!same) return Failure();
            }
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { return JObj.Err(e.Code); }
            ResetFailures();
            return JObj.Ok();
        }

        JObj ChangePin(string oldPin, string newPin)
        {
            if (box == null) return JObj.Err("locked");
            if (!ValidPin(oldPin) || !ValidNewPin(newPin)) return JObj.Err("bad_pin");
            if (WeakPin(newPin)) return JObj.Err("weak_pin");
            var v = Verify(oldPin);
            if (!v.IsOk) return v;
            bool duressOff = Rewrap(newPin, true);
            Log("PIN changed");
            return JObj.Ok().Put("duressOff", duressOff);
        }

        JObj UpgradePin(string newPin)
        {
            if (box == null) return JObj.Err("locked");
            if (!ValidNewPin(newPin)) return JObj.Err("bad_pin");
            if (WeakPin(newPin)) return JObj.Err("weak_pin");
            Parsed p = Parse(File.ReadAllBytes(file));
            if (!p.Kdf.Legacy) return JObj.Err("not_needed");
            Rewrap(newPin, true);
            Log("Security upgraded: Argon2id and a 10-digit PIN");
            return JObj.Ok();
        }

        /// <summary>
        /// Re-locks the current data key with a new PIN and a new TPM key, then deletes the old TPM key. A new PIN also turns
        /// the emergency erase PIN off (true if one was on): it could now be a typo away from the new PIN.
        /// </summary>
        bool Rewrap(string newPin, bool pinChanged)
        {
            Parsed p = Parse(File.ReadAllBytes(file));
            byte[] plain = Key(k => DecryptBody(k, p));
            byte[] salt = Rand.Bytes(16);
            if (pinChanged) RotateKey(newPin, salt, plain); // a new PIN gets a new data key too
            else
            {
                header = BuildHeader(salt, Key(k => Wrap(newPin, salt, k))); // same key (StrengthenNoTpm checks that)
                WriteBody(plain);
            }
            Bytes.Wipe(plain);
            string old = TpmKeyName(p);
            if (old != null) TryDeleteTpmKey(old);
            if (!pinChanged || !File.Exists(duressFile)) return false;
            AppGuard.DataWrite(Dir, () => File.Delete(duressFile));
            return true;
        }

        // ---------------------------------------------------------------- transfer to another device

        string TransferName() { return (transferIsBackup ? "LocalNote backup " : "Private Notes transfer ") + DateTime.Now.ToString("yyyy-MM-dd HHmm") + ".pnt"; }

        IEnumerable<string> ImageFiles()
        {
            if (!Directory.Exists(imgDir)) return new string[0];
            return Directory.GetFiles(imgDir, "*.bin").Where(f => ValidImageId(Path.GetFileNameWithoutExtension(f)));
        }

        /// <summary>
        /// Checks the PIN again, then writes everything into one encrypted transfer file. arg: {"pin":"…","code":true,"backup":false} (or just the PIN).
        /// With code, a new transfer code is mixed into the key and returned once for the page to show; it isn't kept anywhere.
        /// A backup also carries the videos and sounds and uses the heavy no-TPM KDF (it sits on a stick for months, and only PCs open it).
        /// The file is read back and checked before it's offered.
        /// </summary>
        JObj PrepareTransfer(string arg)
        {
            if (box == null) return JObj.Err("locked");
            string pin = arg; bool useCode = false, backup = false;
            if (arg.StartsWith("{")) { var a = Json.Obj(arg); pin = Json.Str(a, "pin"); useCode = Json.Bool(a, "code"); backup = Json.Bool(a, "backup"); }
            var v = Verify(pin);
            if (!v.IsOk) return v;
            Parsed p = Parse(File.ReadAllBytes(file));
            if (p.Kdf.Legacy) return JObj.Err("upgrade_first");
            byte[] plain = Key(k => DecryptBody(k, p));
            var all = ImageFiles().ToLookup(IsMedia, f => Path.GetFileNameWithoutExtension(f));
            var ids = all[false].ToList(); var clips = all[true].ToList(); // the phone app shows pictures only: a transfer leaves clips here
            var meta = new JObj().Put("device", Device()).Put("created", NowMs()).Put("app", "1.3").Put("theme", ThemePref()).Put("images", ids.Count);
            if (backup) meta.Put("backup", true).Put("media", clips.Count);
            string code = useCode ? Transfer.NewCode() : null;
            DeleteTransferFiles();
            Directory.CreateDirectory(transferDir);
            string output = Path.Combine(transferDir, "transfer.pnt");
            try
            {
                using (var fs = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
                    Transfer.Write(fs, pin, code, backup ? ARGON_NO_TPM : Transfer.ARGON_TRANSFER, meta.ToString(), Encoding.UTF8.GetString(plain), Json.Write(AllLog()), ids, ReadImage,
                        backup ? clips : null, id => ReadBlob(id, MEDIA_MAGIC));
                var check = new CountSink();
                using (var fs = File.OpenRead(output)) Transfer.Read(new BufferedStream(fs, 1 << 16), pin, code, check);
                if (!check.HasData || check.Images != ids.Count || check.Clips != (backup ? clips.Count : 0)) throw new IOException("the file didn't read back");
            }
            catch { DeleteTransferFiles(); throw; } // no half-written file left behind (a full disk, an unreadable picture)
            finally { Bytes.Wipe(plain); }
            transferFile = output; transferIsBackup = backup;
            Log((backup ? "Backup created" : "Transfer file created") + (code == null ? "" : backup ? " (with a backup code)" : " (with a transfer code)"));
            return JObj.Ok().Put("bytes", new FileInfo(output).Length).Put("images", ids.Count).Put("media", backup ? 0 : clips.Count).Put("clips", backup ? clips.Count : 0)
                .Put("code", code == null ? "" : Transfer.FormatCode(code));
        }

        sealed class CountSink : Transfer.ISink
        {
            public bool HasData; public int Images, Clips;
            public void Meta(string json) { }
            public void Data(string json) { HasData = true; }
            public void Log(string json) { }
            public void Image(string id, byte[] bytes) { Images++; }
            public void Media(string id, byte[] bytes) { Clips++; }
        }

        static bool SameFile(string a, string b)
        {
            using (var sha = SHA256.Create())
            using (var fa = File.OpenRead(a)) using (var fb = File.OpenRead(b))
                return Bytes.Equal(sha.ComputeHash(fa), sha.ComputeHash(fb));
        }

        /// <summary>Saves the transfer file and a copy of this app into a folder the person picked (USB stick, another drive…).</summary>
        public void WriteTransferTo(string dir)
        {
            Post(() =>
            {
                bool ok = false;
                try
                {
                    if (box == null || transferFile == null) throw new IOException("nothing to save");
                    string dest = Path.Combine(dir, TransferName());
                    File.Copy(transferFile, dest, true);
                    if (!SameFile(transferFile, dest)) throw new IOException("the saved copy differs"); // a failing stick
                    File.Copy(AppGuard.ExePath, Path.Combine(dir, "LocalNote.exe"), true);
                    ok = true;
                    Log(transferIsBackup ? "Backup saved to a folder" : "Transfer files saved to a folder");
                }
                catch { ok = false; }
                host.Notify("__transferSaved", ok);
            });
        }

        /// <summary>A transfer file was picked on this (new) PC: check it and tell the page.</summary>
        public void TransferPicked(string path) { Post(() => TransferPickedNow(path, Path.GetFileName(path))); }

        void TransferPickedNow(string path, string name)
        {
            string json;
            try
            {
                using (var fs = File.OpenRead(path)) restoreHeader = Transfer.ReadHeader(fs);
                restorePath = path;
                json = JObj.Ok().Put("name", name).Put("pinLength", restoreHeader.PinLength).Put("code", restoreHeader.NeedsCode).ToString();
            }
            catch
            {
                restorePath = null;
                json = JObj.Err("not_transfer").Put("name", name).ToString();
            }
            host.Notify("__transferPicked", json);
        }

        sealed class RestoreSink : Transfer.ISink
        {
            readonly Vault vault;
            public string MetaJson, DataJson, LogJson;
            public readonly List<string> Stored = new List<string>();
            public int Clips;
            public RestoreSink(Vault v) { vault = v; }
            public void Meta(string json) { MetaJson = json; }
            public void Data(string json) { DataJson = json; }
            public void Log(string json) { LogJson = json; }
            public void Image(string id, byte[] bytes) { if (!ValidImageId(id)) return; vault.StoreImage(id, bytes); Stored.Add(id); }
            public void Media(string id, byte[] bytes) { if (!ValidImageId(id)) return; vault.StoreBlob(id, bytes, MEDIA_MAGIC); Stored.Add(id); Clips++; }
        }

        /// <summary>arg: {"pin":"…","code":"…"} (or just the PIN, for a file without a code).</summary>
        JObj RestoreTransfer(string arg)
        {
            string pin = arg, code = null;
            if (arg.StartsWith("{")) { var a = Json.Obj(arg); pin = Json.Str(a, "pin"); code = Json.Str(a, "code"); }
            if (File.Exists(file)) return JObj.Err("exists");
            if (restorePath == null || restoreHeader == null) return JObj.Err("no_file");
            if (pin == null || !Regex.IsMatch(pin, "^[0-9]+\\z") || pin.Length != restoreHeader.PinLength) return JObj.Err("bad_pin");
            if (restoreHeader.NeedsCode && (code = Transfer.NormalizeCode(code)) == null) return JObj.Err("bad_code");
            Stream input;
            try { input = File.OpenRead(restorePath); } catch { return JObj.Err("no_file"); }
            JObj r = RestoreFrom(input, pin, code);
            if (!r.IsOk) return r;
            bool deleted = false;
            if (!restoredBackup) try { File.Delete(restorePath); deleted = !File.Exists(restorePath); } catch { } // a backup is kept: it's the person's copy
            restorePath = null; restoreHeader = null;
            return r.Put("deleted", deleted);
        }

        /// <summary>The restore itself, given the transfer file's bytes. Closes the stream.</summary>
        public JObj RestoreFrom(Stream input, string pin) { return RestoreFrom(input, pin, null); }

        public JObj RestoreFrom(Stream input, string pin, string code)
        {
            if (File.Exists(file)) { input.Dispose(); return JObj.Err("exists"); }
            byte[] key = Rand.Bytes(32);
            LockNow();
            box = new KeyBox(key); // images are encrypted with this key as they're restored
            var sink = new RestoreSink(this);
            string failure = null;
            try
            {
                Transfer.Read(new BufferedStream(input, 1 << 16), pin, code, sink);
                if (sink.DataJson == null) failure = "damaged";
            }
            catch (Transfer.WrongPin) { failure = "wrong_pin"; }
            catch (Exception) { failure = "damaged"; }
            finally { input.Dispose(); }
            box.Dispose(); box = null; // not LockNow(): that deletes the transfer folder, which may hold the file being restored
            if (failure != null)
            {
                AppGuard.DataWrite(Dir, () => { foreach (var id in sink.Stored) { try { File.Delete(Path.Combine(imgDir, id + ".bin")); } catch { } } });
                Bytes.Wipe(key);
                return JObj.Err(failure);
            }
            try { Create(pin, Encoding.UTF8.GetBytes(sink.DataJson), key, null); }
            catch (KeystoreException e)
            {
                AppGuard.DataWrite(Dir, () => { foreach (var id in sink.Stored) { try { File.Delete(Path.Combine(imgDir, id + ".bin")); } catch { } } });
                return JObj.Err(e.Code);
            }
            finally { Bytes.Wipe(key); }
            string from = "another device";
            restoredBackup = false;
            try
            {
                var m = Json.Obj(sink.MetaJson ?? "{}");
                from = Json.Str(m, "device", from);
                restoredBackup = Json.Bool(m, "backup");
                string theme = Json.Str(m, "theme", "");
                if (theme == "light" || theme == "dark" || theme == "system") { var pr = Prefs(); pr["theme"] = theme; SavePrefs(pr); host.ThemeChanged(theme); }
            }
            catch { }
            try { WriteMainLog(sink.LogJson == null ? new List<object>() : ((object[])Json.Parse(sink.LogJson)).ToList()); } catch { } // the key box is set by Create above
            Log((restoredBackup ? "Restored from a backup (made on " : "Restored from a transfer (from ") + from + ")");
            return JObj.Ok().Put("data", sink.DataJson).Put("from", from).Put("images", sink.Stored.Count - sink.Clips).Put("media", sink.Clips).Put("backup", restoredBackup);
        }

        /// <summary>Deletes every note, image, the log and the TPM keys. Used by Erase and by deleting the app.</summary>
        public void Erase()
        {
            string tpmKey = null;
            try { if (File.Exists(file)) tpmKey = TpmKeyName(Parse(File.ReadAllBytes(file))); } catch { }
            LockNow();
            pendingImport = null; pendingExport = null;
            if (tpmKey != null) TryDeleteTpmKey(tpmKey); // first: without it the vault can't be opened even from disk blocks that survive deletion (SSDs), or if erasing stops halfway
            Log("All notes erased");
            AppGuard.DataWrite(Dir, () =>
            {
                if (Directory.Exists(imgDir)) foreach (var f in Directory.GetFiles(imgDir)) { try { File.Delete(f); } catch { } }
                try { File.Delete(file); } catch { }
                try { File.Delete(tmp); } catch { }
                try { File.Delete(duressFile); } catch { } // no PIN left for it to stand beside
            });
            ResetFailures();
        }

        /// <summary>Used when the app itself is deleted: also removes the log and its TPM key.</summary>
        public void EraseEverything()
        {
            TryDeleteTpmKey(LogKeyName);
            Erase();
            AppGuard.DataWrite(Dir, () => { foreach (var f in new[] { mainLogFile, logFile, logKeyFile, prefsFile }) { try { File.Delete(f); } catch { } } });
            TryDeleteTpmKey(LogKeyName);
        }

        // ---------------------------------------------------------------- attempts

        static long NowMs() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds; }

        long WaitSeconds()
        {
            var p = Prefs();
            long until = Convert.ToInt64(p.ContainsKey("until") ? p["until"] : 0L);
            long now = NowMs();
            if (until - now > MAX_LOCKOUT_MS) { until = now + MAX_LOCKOUT_MS; p["until"] = until; SavePrefs(p); } // clock moved backwards
            return until > now ? (until - now + 999) / 1000 : 0;
        }

        JObj Failure()
        {
            var p = Prefs();
            int fails = Json.Int(p, "fails", 0) + 1;
            long wait = 0;
            if (fails >= FREE_ATTEMPTS) { int step = Math.Min(fails - FREE_ATTEMPTS, 10); wait = Math.Min(BASE_LOCKOUT_MS << step, MAX_LOCKOUT_MS); }
            p["fails"] = fails; p["until"] = NowMs() + wait;
            SavePrefs(p);
            Log(wait > 0 ? "Wrong PIN entered · locked for " + (wait / 1000) + "s" : "Wrong PIN entered");
            return JObj.Err("wrong_pin").Put("left", Math.Max(0, FREE_ATTEMPTS - fails)).Put("wait", wait / 1000);
        }

        void ResetFailures() { var p = Prefs(); p["fails"] = 0; p["until"] = 0L; SavePrefs(p); }

        Dictionary<string, object> Prefs()
        {
            try { if (File.Exists(prefsFile)) return Json.Obj(File.ReadAllText(prefsFile)) ?? new Dictionary<string, object>(); } catch { }
            return new Dictionary<string, object>();
        }

        void SavePrefs(Dictionary<string, object> p) { Commit(prefsFile, Encoding.UTF8.GetBytes(Json.Write(p))); }

        // ---------------------------------------------------------------- crypto

        static string TpmAuth(byte[] pinKey)
        {
            using (var h = new HMACSHA256(pinKey)) return Rand.Hex(h.ComputeHash(Encoding.ASCII.GetBytes("LocalNote TPM authorisation v1")));
        }

        /// <summary>Encrypts the data key with the PIN, then with a new TPM key. Without a TPM: the PIN layer only, with the heavier ARGON_NO_TPM.</summary>
        Wrapped Wrap(string pin, byte[] salt, byte[] key)
        {
            bool tpm = Tpm.Available();
            Kdf kdf = tpm ? ARGON : ARGON_NO_TPM;
            byte[] pinKey = Derive(pin, salt, kdf);
            try
            {
                byte[] iv = Rand.Bytes(12);
                byte[] inner = Bytes.Concat(iv, AesGcm.Encrypt(pinKey, iv, MAGIC, key));
                if (!tpm) return new Wrapped { Mode = MODE_PIN_ONLY, Blob = inner, Kdf = kdf }; // PC without a TPM: PIN layer only (shown on the lock screen and in Settings)
                // With a TPM present, never fall back silently: a TPM time-out must not quietly weaken the vault.
                string name = "LocalNote-vault-" + Rand.Hex(Rand.Bytes(8));
                try
                {
                    Tpm.Create(name, TpmAuth(pinKey));
                    byte[] rsa = Tpm.Encrypt(name, inner);
                    byte[] n = Encoding.ASCII.GetBytes(name);
                    return new Wrapped { Mode = MODE_TPM, Blob = Bytes.Concat(new[] { (byte)n.Length }, n, rsa), Kdf = kdf };
                }
                catch (Tpm.TpmException e)
                {
                    TryDeleteTpmKey(name);
                    throw new KeystoreException(e.LockedOut ? "tpm_locked" : "keystore");
                }
            }
            finally { Bytes.Wipe(pinKey); }
        }

        static void SplitTpmBlob(byte[] blob, out string name, out byte[] rsa)
        {
            int n = blob[0];
            name = Encoding.ASCII.GetString(blob, 1, n);
            rsa = Bytes.Slice(blob, 1 + n, blob.Length - 1 - n);
        }

        static string TpmKeyName(Parsed p)
        {
            if (p.Mode != MODE_TPM) return null;
            string name; byte[] rsa; SplitTpmBlob(p.Wrapped, out name, out rsa);
            return name;
        }

        static void TryDeleteTpmKey(string name) { try { Tpm.Delete(name); } catch { } }

        public static byte[] Derive(string pin, byte[] salt, Kdf kdf)
        {
            if (kdf.Type == KDF_ARGON2ID)
            {
                byte[] pw = Encoding.UTF8.GetBytes(pin);
                try { return Argon2.Hash(pw, salt, kdf.Iterations, kdf.MemKiB, kdf.Lanes, 32); }
                finally { Bytes.Wipe(pw); }
            }
            using (var k = new Rfc2898DeriveBytes(pin, salt, kdf.Iterations, HashAlgorithmName.SHA256)) return k.GetBytes(32);
        }

        void WriteBody(byte[] plain)
        {
            byte[] iv = Rand.Bytes(12);
            byte[] ct = Key(k => AesGcm.Encrypt(k, iv, header, PadBody(plain)));
            Commit(file, Bytes.Concat(header, iv, ct));
        }

        // vault.bin's body is padded with trailing spaces to a multiple of BODY_PAD, so the file size shows only a coarse bucket
        // and not the exact length of the notes (the plaintext is JSON and never ends in a space). Transfer/backup files and the
        // page always get the trimmed JSON. Older versions parse the padded JSON without trouble, so this needs no format change.
        const int BODY_PAD = 4096;
        internal static byte[] PadBody(byte[] plain)
        {
            int pad = BODY_PAD - (plain.Length % BODY_PAD); // 1..BODY_PAD spaces, so the length is always a clean multiple
            byte[] o = new byte[plain.Length + pad];
            Buffer.BlockCopy(plain, 0, o, 0, plain.Length);
            for (int i = plain.Length; i < o.Length; i++) o[i] = (byte)' ';
            return o;
        }
        internal static byte[] Unpad(byte[] plain)
        {
            int n = plain.Length;
            while (n > 0 && plain[n - 1] == (byte)' ') n--;
            return n == plain.Length ? plain : Bytes.Slice(plain, 0, n);
        }
        static byte[] DecryptBody(byte[] key, Parsed p) { return Unpad(AesGcm.Decrypt(key, p.Iv, p.Header, p.Body)); }

        /// <summary>Writes a file safely: a temporary file first, flushed to disk, then swapped in with one rename.</summary>
        void Commit(string target, byte[] content)
        {
            string t = target + ".tmp";
            AppGuard.DataWrite(Dir, () =>
            {
                using (var fs = new FileStream(t, FileMode.Create, FileAccess.Write, FileShare.None)) { fs.Write(content, 0, content.Length); fs.Flush(true); }
                AppGuard.ReplaceFile(t, target);
                AppGuard.ProtectFile(target);
            });
        }

        // ---------------------------------------------------------------- images

        public static bool ValidImageId(string id) { return id != null && Regex.IsMatch(id, "^[0-9a-f]{16}\\z"); }

        /// <summary>Images live in images\&lt;id&gt;.bin, each encrypted with the same data key as the notes.</summary>
        /// Videos and sounds live beside them as the same kind of file, marked PNM1 (the mark is also in the authenticated data, so one can't pass for the other).
        public byte[] ReadImage(string id) { return ReadBlob(id, IMG_MAGIC); }

        byte[] ReadBlob(string id, byte[] magic)
        {
            if (box == null) throw new InvalidOperationException("locked");
            if (!ValidImageId(id)) throw new IOException("bad id");
            byte[] all = File.ReadAllBytes(Path.Combine(imgDir, id + ".bin"));
            if (all.Length < 32 || !Bytes.StartsWith(all, magic)) throw new IOException("wrong kind of file");
            return Key(k => AesGcm.Decrypt(k, Bytes.Slice(all, 4, 12), Bytes.Concat(magic, Encoding.ASCII.GetBytes(id)), all, 16));
        }

        static bool IsMedia(string f)
        {
            var m = new byte[4];
            try { using (var fs = File.OpenRead(f)) return fs.Read(m, 0, 4) == 4 && Bytes.StartsWith(m, MEDIA_MAGIC); } catch { return false; }
        }

        string StoreImage(byte[] plain) { return StoreBlob(Rand.Hex(Rand.Bytes(8)), plain, IMG_MAGIC); }

        string StoreImage(string id, byte[] plain) { return StoreBlob(id, plain, IMG_MAGIC); }

        string StoreBlob(string id, byte[] plain, byte[] magic)
        {
            if (box == null) throw new InvalidOperationException("locked");
            if (!ValidImageId(id)) throw new IOException("bad id");
            AppGuard.DataWrite(Dir, () => { Directory.CreateDirectory(imgDir); AppGuard.ProtectDir(imgDir); });
            byte[] iv = Rand.Bytes(12);
            byte[] ct = Key(k => AesGcm.Encrypt(k, iv, Bytes.Concat(magic, Encoding.ASCII.GetBytes(id)), plain));
            Commit(Path.Combine(imgDir, id + ".bin"), Bytes.Concat(magic, iv, ct));
            return id;
        }

        /// <summary>A clip for the player, decrypted on the vault's own thread; null if locked or unreadable.</summary>
        public System.Threading.Tasks.Task<byte[]> ReadMediaAsync(string id)
        {
            var t = new System.Threading.Tasks.TaskCompletionSource<byte[]>();
            Post(() => { try { t.SetResult(ReadBlob(id, MEDIA_MAGIC)); } catch { t.SetResult(null); } });
            return t.Task;
        }

        /// <summary>Reads picked videos and sounds, strips their metadata (see Media), encrypts and stores them.</summary>
        public void AddMedia(IList<string> paths)
        {
            Post(() =>
            {
                var sb = new StringBuilder("[");
                int failed = 0;
                foreach (var p in paths)
                {
                    try
                    {
                        if (box == null || new FileInfo(p).Length > Media.MAX_BYTES) { failed++; continue; }
                        string kind;
                        byte[] clean = Media.Clean(File.ReadAllBytes(p), Path.GetExtension(p), out kind);
                        string id = StoreBlob(Rand.Hex(Rand.Bytes(8)), clean, MEDIA_MAGIC);
                        if (sb.Length > 1) sb.Append(',');
                        sb.Append("{\"id\":\"").Append(id).Append("\",\"kind\":\"").Append(kind).Append("\",\"size\":").Append(clean.Length + 32).Append('}');
                    }
                    catch { failed++; }
                }
                host.Notify("__mediaAdded", sb.Append(']').ToString(), failed);
            });
        }

        /// <summary>Reads picked photos, shrinks them to at most 1600px, encrypts and stores them.</summary>
        public void AddImages(IList<string> paths)
        {
            Post(() =>
            {
                var sb = new StringBuilder("[");
                int failed = 0;
                foreach (var p in paths)
                {
                    try
                    {
                        if (box == null || new FileInfo(p).Length > Importer.MAX_FILE_BYTES) { failed++; continue; }
                        var im = Images.Process(File.ReadAllBytes(p), Path.GetExtension(p));
                        string id = StoreImage(im.Bytes);
                        string mime = im.Png ? "image/png" : "image/jpeg";
                        if (sb.Length > 1) sb.Append(',');
                        sb.Append("{\"id\":\"").Append(id).Append("\",\"pw\":").Append(im.Width).Append(",\"ph\":").Append(im.Height)
                          .Append(",\"size\":").Append(im.Bytes.Length + 32).Append(",\"data\":")
                          .Append(Json.Quote("data:" + mime + ";base64," + Convert.ToBase64String(im.Bytes))).Append('}');
                    }
                    catch { failed++; }
                }
                host.Notify("__imagesAdded", sb.Append(']').ToString(), failed);
            });
        }

        // ---------------------------------------------------------------- export

        public void WriteExport(string path)
        {
            Post(() =>
            {
                var o = pendingExport; pendingExport = null;
                bool ok = false;
                if (o != null)
                {
                    try
                    {
                        File.WriteAllBytes(path, o.Bytes);
                        ok = true;
                        Log("Exported " + o.Count + (o.Count == 1 ? " page" : " pages") + " as " + (o.Format == "docx" ? "Word" : "text"));
                    }
                    catch { ok = false; }
                }
                host.Notify("__exportDone", ok);
            });
        }

        public void CancelExport() { Post(() => pendingExport = null); }

        public void LogAsync(string e) { Post(() => Log(e)); }

        // ---------------------------------------------------------------- access log

        public static string Device()
        {
            try
            {
                string product = "Windows";
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    int build; int.TryParse(Convert.ToString(k.GetValue("CurrentBuildNumber")), out build);
                    product = build >= 22000 ? "Windows 11" : "Windows 10";
                }
                return Environment.MachineName + " · " + product;
            }
            catch { return "This PC"; }
        }

        /// <summary>
        /// Appends to the activity log. The main log is encrypted with the data key, so reading it needs the PIN —
        /// and it's only ever shown while unlocked. Events logged while locked (a wrong PIN) can't use that key, so they
        /// go to a small pending file under a TPM key that needs no PIN, and are folded into the main log on the next unlock.
        /// (An upgrade from the old single-file log reads as a pending file and migrates on first unlock.)
        /// </summary>
        void Log(string e)
        {
            var entry = new Dictionary<string, object> { { "t", NowMs() }, { "e", e }, { "d", Device() } };
            try
            {
                if (box == null) { AppendPending(entry); return; }   // locked: buffer it under the no-PIN key
                var arr = ReadMainLog();
                arr.AddRange(ReadPending());                              // fold in anything logged while locked
                ClearPending();
                arr.Add(entry);
                WriteMainLog(arr.Skip(Math.Max(0, arr.Count - MAX_LOG)).ToList());
            }
            catch { }
        }

        /// <summary>The whole log, for display or transfer: the PIN-encrypted history plus anything still pending. Needs unlock.</summary>
        List<object> AllLog() { var a = ReadMainLog(); a.AddRange(ReadPending()); return a; }

        List<object> ReadMainLog() { return box == null ? new List<object>() : Key(k => ReadLogFile(mainLogFile, k)); }
        void WriteMainLog(List<object> arr) { Key(k => { WriteLogFile(mainLogFile, k, arr); return 0; }); }

        List<object> ReadPending() { return ReadLogFile(logFile, LogKey(false)); }
        void AppendPending(Dictionary<string, object> entry)
        {
            var arr = ReadPending(); arr.Add(entry);
            WriteLogFile(logFile, LogKey(true), arr.Skip(Math.Max(0, arr.Count - MAX_LOG)).ToList()); // cap so a locked app can't grow it without bound
        }
        void ClearPending() { try { if (File.Exists(logFile)) AppGuard.DataWrite(Dir, () => File.Delete(logFile)); } catch { } }

        List<object> ReadLogFile(string path, byte[] key)
        {
            try
            {
                if (key == null || !File.Exists(path)) return new List<object>();
                byte[] all = File.ReadAllBytes(path);
                if (all.Length < 17 || !Bytes.StartsWith(all, LOG_MAGIC)) return new List<object>();
                byte[] plain = AesGcm.Decrypt(key, Bytes.Slice(all, 4, 12), LOG_MAGIC, all, 16);
                return ((object[])Json.Parse(Encoding.UTF8.GetString(plain))).ToList();
            }
            catch { return new List<object>(); } // wrong key (e.g. old log left by a different data key): treat as empty
        }

        void WriteLogFile(string path, byte[] key, List<object> arr)
        {
            byte[] plain = Encoding.UTF8.GetBytes(Json.Write(arr));
            byte[] iv = Rand.Bytes(12);
            Commit(path, Bytes.Concat(LOG_MAGIC, iv, AesGcm.Encrypt(key, iv, LOG_MAGIC, plain)));
        }

        // The pending file's key: a TPM key with no authorisation, so the app can log while locked. It protects only the
        // short list of locked-time events, never the main history.
        byte[] LogKey(bool create)
        {
            if (logKey != null) return logKey;
            if (File.Exists(logKeyFile))
            {
                byte[] blob = File.ReadAllBytes(logKeyFile);
                try { return logKey = blob[0] == MODE_TPM ? Tpm.Decrypt(LogKeyName, null, Bytes.Slice(blob, 1, blob.Length - 1)) : Bytes.Slice(blob, 1, blob.Length - 1); }
                catch { } // TPM key gone (TPM cleared, older build's shared key): the old pending log is unreadable, so start a new one below
            }
            if (!create) return null;
            byte[] k = Rand.Bytes(32);
            byte[] stored;
            try { Tpm.Create(LogKeyName, null); stored = Bytes.Concat(new[] { (byte)MODE_TPM }, Tpm.Encrypt(LogKeyName, k)); }
            catch { stored = Bytes.Concat(new[] { (byte)MODE_PIN_ONLY }, k); }
            Commit(logKeyFile, stored);
            return logKey = k;
        }

        // ---------------------------------------------------------------- file format

        static byte[] BuildHeader(byte[] salt, Wrapped w)
        {
            Kdf kdf = w.Kdf;
            var o = new MemoryStream();
            o.Write(MAGIC, 0, 4);
            o.WriteByte(2);
            o.WriteByte((byte)w.Mode);
            o.WriteByte((byte)kdf.Type);
            o.WriteByte((byte)kdf.PinLength);
            Bytes.PutInt(o, kdf.Iterations);
            Bytes.PutInt(o, kdf.MemKiB);
            o.WriteByte((byte)kdf.Lanes);
            o.Write(salt, 0, 16);
            Bytes.PutShort(o, w.Blob.Length);
            o.Write(w.Blob, 0, w.Blob.Length);
            return o.ToArray();
        }

        static Parsed Parse(byte[] all)
        {
            if (!Bytes.StartsWith(all, MAGIC)) throw new IOException("not a vault");
            int pos = 4;
            int version = all[pos++];
            var p = new Parsed { Mode = all[pos++] };
            if (version == 1)
            {
                int iterations = Bytes.GetInt(all, pos); pos += 4;
                if (iterations < 1000 || iterations > 10000000) throw new IOException("bad header");
                p.Kdf = new Kdf(KDF_PBKDF2, iterations, 0, 1, 6);
            }
            else if (version == 2)
            {
                int type = all[pos++], pinLength = all[pos++], iterations = Bytes.GetInt(all, pos), memKiB = Bytes.GetInt(all, pos + 4), lanes = all[pos + 8];
                pos += 9;
                if (type == KDF_ARGON2ID) { if (iterations < 1 || iterations > 20 || memKiB < 8192 || memKiB > 1 << 20 || lanes < 1 || lanes > 16) throw new IOException("bad header"); }
                else if (type == KDF_PBKDF2) { if (iterations < 1000 || iterations > 10000000) throw new IOException("bad header"); }
                else throw new IOException("unknown kdf");
                if (pinLength < 4 || pinLength > 16) throw new IOException("bad header");
                p.Kdf = new Kdf(type, iterations, memKiB, lanes, pinLength);
            }
            else throw new IOException("unsupported version");
            p.Salt = Bytes.Slice(all, pos, 16); pos += 16;
            int len = (all[pos] << 8) | all[pos + 1]; pos += 2;
            p.Wrapped = Bytes.Slice(all, pos, len); pos += len;
            p.Header = Bytes.Slice(all, 0, pos);
            p.Iv = Bytes.Slice(all, pos, 12); pos += 12;
            p.Body = Bytes.Slice(all, pos, all.Length - pos);
            return p;
        }

        // ---------------------------------------------------------------- helpers

        /// <summary>Any PIN an existing vault might use (6 digits for pre-1.3 vaults, 10 now).</summary>
        static bool ValidPin(string pin) { return pin != null && Regex.IsMatch(pin, "^[0-9]{4,16}\\z"); }

        /// <summary>New PINs must be exactly 10 digits.</summary>
        static bool ValidNewPin(string pin) { return pin != null && Regex.IsMatch(pin, "^[0-9]{" + PIN_LENGTH + "}\\z"); }

        /// <summary>
        /// Easy-to-guess new PINs: 3 or fewer different digits, a block of up to 5 digits repeated (1212121212, 1234512345), or
        /// the same step all along (0123456789, 9876543210, 1357913579). Guessers try these first, whatever the 10^10 PINs. Existing
        /// PINs keep working; only new ones (setup, change, upgrade, emergency erase) are checked.
        /// </summary>
        public static bool WeakPin(string pin)
        {
            if (pin.Distinct().Count() <= 3) return true;
            for (int p = 1; p <= 5; p++) { bool rep = true; for (int i = p; i < pin.Length && rep; i++) rep = pin[i] == pin[i - p]; if (rep) return true; }
            int step = (pin[1] - pin[0] + 10) % 10; bool same = true;
            for (int i = 2; i < pin.Length && same; i++) same = (pin[i] - pin[i - 1] + 10) % 10 == step;
            return same;
        }
    }
}

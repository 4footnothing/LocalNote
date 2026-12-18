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
    /// - Optional (keyMode 3, Windows only): Windows Hello as a second factor. The PIN-layer key is mixed with a random
    ///   secret that only a Windows Hello key releases, after Windows' own prompt; a recovery code also releases it,
    ///   so a reset Windows Hello can't lock the notes away. The PIN is still checked by the TPM first.
    ///   wrapped = tpmLen(2) | TPM blob | nameLen(1) | Hello key name | ctLen(2) | Hello-encrypted secret | recSalt(16) | recIv(12) | recovery-encrypted secret
    /// </summary>
    sealed class Vault
    {
        static readonly byte[] MAGIC = Encoding.ASCII.GetBytes("PNV1"), IMG_MAGIC = Encoding.ASCII.GetBytes("PNI1"), LOG_MAGIC = Encoding.ASCII.GetBytes("PNL1");
        /// <summary>The log's TPM key, one per data folder: Tpm.Create overwrites by name, so a shared name let a second vault clobber it.</summary>
        internal readonly string LogKeyName;
        const int MAX_LOG = 300;
        public const int PIN_LENGTH = 10, KDF_PBKDF2 = 1, KDF_ARGON2ID = 2;
        const int ARGON_T = 3, ARGON_M_KIB = 65536, ARGON_P = 4;
        const int FREE_ATTEMPTS = 5;
        const long BASE_LOCKOUT_MS = 30000L, MAX_LOCKOUT_MS = 15 * 60000L;
        public const int MODE_PIN_ONLY = 0, MODE_TPM = 2, MODE_TPM_HELLO = 3;
        /// <summary>Windows Hello. Replaced by a fake in the tests.</summary>
        internal ISecondFactor Second = new Hello();
        public static readonly Kdf ARGON = new Kdf(KDF_ARGON2ID, ARGON_T, ARGON_M_KIB, ARGON_P, PIN_LENGTH);

        readonly IHost host;
        public readonly string Dir;
        readonly string file, tmp, imgDir, mainLogFile, logFile, logKeyFile, prefsFile, transferDir;
        string transferFile, restorePath;
        Transfer.Header restoreHeader;
        readonly BlockingCollection<Action> queue = new BlockingCollection<Action>();
        byte[] logKey;

        // Held only while unlocked.
        byte[] dataKey, header;
        byte[] helloSecret; // keyMode 3: lets a PIN change or check run without another Windows Hello prompt
        volatile string pendingImport;
        Exporter.Output pendingExport;

        sealed class Parsed { public byte[] Header, Salt, Wrapped, Iv, Body; public int Mode; public Kdf Kdf; }
        sealed class Wrapped { public int Mode; public byte[] Blob; }
        sealed class HelloPart { public string Name; public byte[] Ct, RecSalt, RecIv, RecCt; }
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
            transferDir = Path.Combine(cacheDir, "transfer");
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
        public bool Unlocked { get { return dataKey != null; } }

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
            bool was = dataKey != null;
            Bytes.Wipe(dataKey); Bytes.Wipe(helloSecret);
            dataKey = null; header = null; helloSecret = null;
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
                        int pinLength = PIN_LENGTH; bool legacy = false, hello = false;
                        if (File.Exists(file)) { try { var hp = Parse(File.ReadAllBytes(file)); pinLength = hp.Kdf.PinLength; legacy = hp.Kdf.Legacy; hello = hp.Mode == MODE_TPM_HELLO; } catch { } }
                        return JObj.Ok().Put("setup", File.Exists(file)).Put("wait", WaitSeconds()).Put("unlocked", dataKey != null)
                            .Put("pinLength", pinLength).Put("legacy", legacy).Put("newPinLength", PIN_LENGTH).Put("hello", hello);
                    }
                case "setup":
                    {
                        var a = Json.Obj(arg);
                        string pin = Json.Str(a, "pin");
                        if (!ValidNewPin(pin)) return JObj.Err("bad_pin");
                        if (File.Exists(file)) return JObj.Err("exists");
                        Create(pin, Encoding.UTF8.GetBytes(Json.Str(a, "data", "")), null, "PIN created");
                        return JObj.Ok();
                    }
                case "unlock": return Unlock(arg);
                case "verify": return Verify(arg);
                case "save":
                    if (dataKey == null || header == null) return JObj.Err("locked");
                    WriteBody(Encoding.UTF8.GetBytes(arg));
                    return JObj.Ok();
                case "changePin":
                    {
                        var a = Json.Obj(arg);
                        return ChangePin(Json.Str(a, "old"), Json.Str(a, "pin"));
                    }
                case "upgradePin": return UpgradePin(arg);
                case "enableHello": return EnableHello(arg);
                case "disableHello": return DisableHello(arg);
                case "prepareTransfer": return PrepareTransfer(arg);
                case "usbSend":
                    {
                        if (dataKey == null) return JObj.Err("locked");
                        if (transferFile == null || !File.Exists(transferFile)) return JObj.Err("no_package");
                        string status = PhoneLink.SendToPhone(transferFile, TransferName());
                        if (status == "ok") Log("Copied to a phone over USB");
                        return status == "ok" ? JObj.Ok() : JObj.Err(status);
                    }
                case "saveTransfer":
                    if (dataKey == null) return JObj.Err("locked");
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
                        if (dataKey == null) return JObj.Err("locked");
                        string p = pendingImport; pendingImport = null;
                        return JObj.Ok().Put("import", p ?? "");
                    }
                case "info":
                    {
                        long imgBytes = 0; int imgCount = 0;
                        foreach (var f in ImageFiles()) { imgBytes += new FileInfo(f).Length; imgCount++; }
                        Kdf cur = null;
                        try { if (header != null) cur = Parse(File.ReadAllBytes(file)).Kdf; } catch { }
                        return JObj.Ok().Put("bytes", File.Exists(file) ? new FileInfo(file).Length : 0).Put("hardware", header != null && (header[5] == MODE_TPM || header[5] == MODE_TPM_HELLO))
                            .Put("hello", header != null && header[5] == MODE_TPM_HELLO).Put("helloAvailable", Second.Available)
                            .Put("kdf", cur == null ? "" : cur.Type == KDF_ARGON2ID ? "Argon2id" : "PBKDF2")
                            .Put("imgBytes", imgBytes).Put("imgCount", imgCount).Put("device", Device());
                    }
                case "getImage":
                    {
                        if (dataKey == null) return JObj.Err("locked");
                        byte[] img = ReadImage(arg);
                        string mime = img.Length > 1 && img[0] == 0x89 && img[1] == 'P' ? "image/png" : "image/jpeg";
                        return JObj.Ok().Put("data", "data:" + mime + ";base64," + Convert.ToBase64String(img));
                    }
                case "imageInfo":
                    {
                        if (dataKey == null) return JObj.Err("locked");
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
                        if (dataKey == null) return JObj.Err("locked");
                        var keep = new HashSet<string>(arg.Split(',').Select(s => s.Trim()).Where(ValidImageId));
                        int deleted = 0;
                        DateTime cutoff = DateTime.UtcNow.AddMinutes(-10); // never touch images added in the last 10 minutes
                        var doomed = ImageFiles().Where(f => !keep.Contains(Path.GetFileNameWithoutExtension(f)) && File.GetLastWriteTimeUtc(f) < cutoff).ToList();
                        if (doomed.Count > 0) AppGuard.DataWrite(Dir, () => { foreach (var f in doomed) { try { File.Delete(f); deleted++; } catch { } } });
                        return JObj.Ok().Put("deleted", deleted);
                    }
                case "getLog":
                    if (dataKey == null) return JObj.Err("locked");
                    return JObj.Ok().Put("log", Json.Write(AllLog()));
                case "clearLog":
                    if (dataKey == null) return JObj.Err("locked");
                    WriteMainLog(new List<object>()); ClearPending();
                    Log("Activity log cleared");
                    return JObj.Ok();
                case "logEvent":
                    {
                        if (dataKey == null) return JObj.Err("locked");
                        string e = Regex.Replace(arg, "[\\x00-\\x1f]", " ").Trim();
                        if (e.Length > 0) Log(e.Length > 100 ? e.Substring(0, 100) : e);
                        return JObj.Ok();
                    }
                case "export":
                    {
                        if (dataKey == null) return JObj.Err("locked");
                        pendingExport = Exporter.Build(Json.Obj(arg), ReadImage);
                        host.SaveFile(pendingExport.Name, pendingExport.Mime);
                        return JObj.Ok().Put("name", pendingExport.Name);
                    }
                case "printPdf":
                    {
                        if (dataKey == null) return JObj.Err("locked");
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
                        if (dataKey == null) return JObj.Err("locked");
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
            string oldTpmKey = null, oldHelloKey = null;
            try { if (File.Exists(file)) { var old = Parse(File.ReadAllBytes(file)); oldTpmKey = TpmKeyName(old); oldHelloKey = HelloKeyName(old); } } catch { }
            LockNow();
            byte[] salt = Rand.Bytes(16);
            Wrapped w = Wrap(pin, salt, ARGON, key, null, null);
            dataKey = key;
            header = BuildHeader(salt, ARGON, w);
            WriteBody(plain);
            if (oldTpmKey != null) TryDeleteTpmKey(oldTpmKey);
            if (oldHelloKey != null) TryDeleteHelloKey(oldHelloKey);
            ResetFailures();
            if (logEvent != null) Log(logEvent);
        }

        /// <summary>
        /// Opens the data key with the PIN. Throws WrongPinException or KeystoreException.
        /// keyMode 3 also needs the Windows Hello secret: the one already known (unlocked), else from the recovery
        /// code, else from Windows Hello (its prompt). pinOnly: stop once the TPM has accepted the PIN (returns null).
        /// </summary>
        byte[] Open(string pin, Parsed p) { byte[] h; return Open(pin, p, null, null, false, out h); }

        byte[] Open(string pin, Parsed p, byte[] knownHello, string recovery, bool pinOnly, out byte[] hello)
        {
            hello = null;
            byte[] pinKey = Derive(pin, p.Salt, p.Kdf);
            try
            {
                byte[] inner;
                if (p.Mode == MODE_TPM || p.Mode == MODE_TPM_HELLO)
                {
                    string name; byte[] rsa; SplitTpmBlob(TpmPart(p), out name, out rsa);
                    try { inner = Tpm.Decrypt(name, TpmAuth(pinKey), rsa); }
                    catch (Tpm.TpmException e)
                    {
                        if (e.AuthFailed) throw new WrongPinException();
                        throw new KeystoreException(e.LockedOut ? "tpm_locked" : "keystore");
                    }
                }
                else if (p.Mode == MODE_PIN_ONLY) inner = p.Wrapped;
                else throw new KeystoreException("keystore"); // e.g. an Android-keystore vault copied over by hand
                if (p.Mode == MODE_TPM_HELLO)
                {
                    if (pinOnly) return null; // the TPM accepted the PIN-derived authorisation: the PIN is right
                    HelloPart hp = HelloOf(p);
                    byte[] h = knownHello != null ? (byte[])knownHello.Clone() : recovery != null ? Recover(recovery, hp) : FromHello(hp);
                    byte[] k = InnerKey(pinKey, h);
                    try { byte[] key = AesGcm.Decrypt(k, Bytes.Slice(inner, 0, 12), MAGIC, inner, 12); hello = h; return key; }
                    catch (AesGcm.TagMismatch) { Bytes.Wipe(h); throw new KeystoreException("hello_failed"); } // the PIN was right (the TPM said so)
                    finally { Bytes.Wipe(k); }
                }
                try { return AesGcm.Decrypt(pinKey, Bytes.Slice(inner, 0, 12), MAGIC, inner, 12); }
                catch (AesGcm.TagMismatch) { throw new WrongPinException(); }
            }
            finally { Bytes.Wipe(pinKey); }
        }

        byte[] FromHello(HelloPart hp)
        {
            try { return Second.Decrypt(hp.Name, hp.Ct); }
            catch (Hello.HelloException e) { throw new KeystoreException(e.Cancelled ? "hello_cancelled" : e.Missing ? "hello_missing" : "hello_failed"); }
        }

        static byte[] Recover(string code, HelloPart hp)
        {
            string c = NormalizeCode(code);
            if (c == null) throw new KeystoreException("bad_recovery");
            byte[] rk = Derive(c, hp.RecSalt, ARGON);
            try { return AesGcm.Decrypt(rk, hp.RecIv, MAGIC, hp.RecCt); }
            catch (AesGcm.TagMismatch) { throw new KeystoreException("bad_recovery"); }
            finally { Bytes.Wipe(rk); }
        }

        /// <summary>arg: the PIN, or {"pin":…, "recovery":…} to use the recovery code instead of Windows Hello.</summary>
        JObj Unlock(string arg)
        {
            string pin = arg, recovery = null;
            if (arg.StartsWith("{")) { var a = Json.Obj(arg); pin = Json.Str(a, "pin"); recovery = Json.Str(a, "recovery", null); }
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            if (!File.Exists(file)) return JObj.Err("no_vault");
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return JObj.Err("bad_pin");
            byte[] key, hello;
            try { key = Open(pin, p, null, recovery, false, out hello); }
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { if (e.Code.StartsWith("hello_") || e.Code == "bad_recovery") ResetFailures(); return JObj.Err(e.Code); } // the TPM accepted the PIN
            byte[] plain = DecryptBody(key, p);
            LockNow();
            dataKey = key; header = p.Header; helloSecret = hello;
            if (recovery != null) Log("Unlocked with the recovery code");
            ResetFailures();
            Log("Unlocked");
            host.Unlocked();
            return JObj.Ok().Put("data", Encoding.UTF8.GetString(plain)).Put("upgrade", p.Kdf.Legacy);
        }

        /// <summary>Checks the PIN without unlocking (used to approve moving or deleting the app from Explorer).</summary>
        JObj CheckPin(string pin)
        {
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return Failure();
            byte[] unused;
            try { Bytes.Wipe(Open(pin, p, null, null, true, out unused)); } // deleting or moving the app reveals nothing: the PIN alone will do
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { return JObj.Err(e.Code); }
            ResetFailures();
            return JObj.Ok();
        }

        JObj Verify(string pin)
        {
            if (dataKey == null) return JObj.Err("locked");
            if (!ValidPin(pin)) return JObj.Err("bad_pin");
            long wait = WaitSeconds();
            if (wait > 0) return JObj.Err("locked_out").Put("wait", wait);
            Parsed p = Parse(File.ReadAllBytes(file));
            if (pin.Length != p.Kdf.PinLength) return Failure();
            try
            {
                byte[] h;
                byte[] k = Open(pin, p, helloSecret, null, false, out h); // checked against the key in use: a swapped vault file with a PIN of its own fails
                bool same = Bytes.Equal(k, dataKey);
                Bytes.Wipe(k); Bytes.Wipe(h);
                if (!same) return Failure();
            }
            catch (WrongPinException) { return Failure(); }
            catch (KeystoreException e) { return JObj.Err(e.Code); }
            ResetFailures();
            return JObj.Ok();
        }

        JObj ChangePin(string oldPin, string newPin)
        {
            if (dataKey == null) return JObj.Err("locked");
            if (!ValidPin(oldPin) || !ValidNewPin(newPin)) return JObj.Err("bad_pin");
            var v = Verify(oldPin);
            if (!v.IsOk) return v;
            Rewrap(newPin);
            Log("PIN changed");
            return JObj.Ok();
        }

        JObj UpgradePin(string newPin)
        {
            if (dataKey == null) return JObj.Err("locked");
            if (!ValidNewPin(newPin)) return JObj.Err("bad_pin");
            Parsed p = Parse(File.ReadAllBytes(file));
            if (!p.Kdf.Legacy) return JObj.Err("not_needed");
            Rewrap(newPin);
            Log("Security upgraded: Argon2id and a 10-digit PIN");
            return JObj.Ok();
        }

        /// <summary>Re-locks the current data key with a new PIN and a new TPM key (keeping Windows Hello as it is), then deletes the old TPM key.</summary>
        void Rewrap(string newPin)
        {
            Parsed p = Parse(File.ReadAllBytes(file));
            Rewrap(newPin, p, p.Mode == MODE_TPM_HELLO ? helloSecret : null, p.Mode == MODE_TPM_HELLO ? HelloOf(p) : null);
        }

        void Rewrap(string pin, Parsed p, byte[] hello, HelloPart hp)
        {
            if (hp != null && hello == null) throw new KeystoreException("hello_failed");
            byte[] plain = DecryptBody(dataKey, p);
            byte[] salt = Rand.Bytes(16);
            header = BuildHeader(salt, ARGON, Wrap(pin, salt, ARGON, dataKey, hello, hp));
            WriteBody(plain);
            Bytes.Wipe(plain);
            string old = TpmKeyName(p);
            if (old != null) TryDeleteTpmKey(old);
        }

        /// <summary>Turns on Windows Hello as a second factor. Returns the recovery code, shown once.</summary>
        JObj EnableHello(string pin)
        {
            if (dataKey == null) return JObj.Err("locked");
            var v = Verify(pin);
            if (!v.IsOk) return v;
            Parsed p = Parse(File.ReadAllBytes(file));
            if (p.Mode == MODE_TPM_HELLO) return JObj.Err("already");
            if (p.Mode != MODE_TPM) return JObj.Err("no_tpm"); // shortcut: PIN-only vaults (no TPM) can't add it; their PIN check is the tag, which a second secret would blur
            if (!Second.Available) return JObj.Err("hello_unavailable");
            string name;
            try { name = Second.Create(); }
            catch (Hello.HelloException e) { return JObj.Err(e.Cancelled ? "hello_cancelled" : "hello_failed"); }
            byte[] h = Rand.Bytes(32), oldHeader = header;
            string code = NewCode();
            try
            {
                var hp = new HelloPart { Name = name, Ct = Second.Encrypt(name, h), RecSalt = Rand.Bytes(16), RecIv = Rand.Bytes(12) };
                byte[] rk = Derive(NormalizeCode(code), hp.RecSalt, ARGON);
                try { hp.RecCt = AesGcm.Encrypt(rk, hp.RecIv, MAGIC, h); } finally { Bytes.Wipe(rk); }
                // Proves the new key really opens the secret before the vault depends on it (a prompt, the second of two).
                byte[] back = Second.Decrypt(name, hp.Ct);
                bool same = Bytes.Equal(back, h); Bytes.Wipe(back);
                if (!same) throw new KeystoreException("hello_failed");
                Rewrap(pin, p, h, hp); // the commit: an atomic replace of vault.bin
            }
            catch (Exception e)
            {
                bool committed = false;
                try { committed = HelloKeyName(Parse(File.ReadAllBytes(file))) == name; } catch { }
                if (committed) { helloSecret = h; Log("Windows Hello turned on"); return JObj.Ok().Put("code", code); } // the code must be shown: the vault depends on it now
                // vault.bin wasn't replaced, so it still opens with the PIN alone: put the old header back (the next save writes it) and drop the new key
                header = oldHeader;
                Bytes.Wipe(h);
                TryDeleteHelloKey(name);
                var he = e as Hello.HelloException;
                if (he != null) return JObj.Err(he.Cancelled ? "hello_cancelled" : "hello_failed");
                throw;
            }
            helloSecret = h;
            Log("Windows Hello turned on");
            return JObj.Ok().Put("code", code);
        }

        JObj DisableHello(string pin)
        {
            if (dataKey == null) return JObj.Err("locked");
            var v = Verify(pin);
            if (!v.IsOk) return v;
            Parsed p = Parse(File.ReadAllBytes(file));
            if (p.Mode != MODE_TPM_HELLO) return JObj.Err("not_on");
            string name = HelloKeyName(p);
            Rewrap(pin, p, null, null);
            Bytes.Wipe(helloSecret); helloSecret = null;
            TryDeleteHelloKey(name);
            Log("Windows Hello turned off");
            return JObj.Ok();
        }

        // ---------------------------------------------------------------- recovery code: 25 characters (125 bits), Crockford base32

        const string CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        static string NewCode()
        {
            byte[] r = Rand.Bytes(25);
            var sb = new StringBuilder();
            for (int i = 0; i < 25; i++) { if (i > 0 && i % 5 == 0) sb.Append('-'); sb.Append(CODE_ALPHABET[r[i] & 31]); }
            return sb.ToString();
        }

        /// <summary>The code as typed, in canonical form (case, dashes, spaces and look-alikes don't matter), or null if it can't be one.</summary>
        internal static string NormalizeCode(string code)
        {
            if (code == null) return null;
            var sb = new StringBuilder();
            foreach (char ch in code.ToUpperInvariant())
            {
                char c = ch == 'O' ? '0' : ch == 'I' || ch == 'L' ? '1' : ch;
                if (CODE_ALPHABET.IndexOf(c) >= 0) sb.Append(c);
                else if (c != '-' && c != ' ') return null;
            }
            return sb.Length == 25 ? sb.ToString() : null;
        }

        // ---------------------------------------------------------------- transfer to another device

        static string TransferName() { return "Private Notes transfer " + DateTime.Now.ToString("yyyy-MM-dd HHmm") + ".pnt"; }

        IEnumerable<string> ImageFiles()
        {
            if (!Directory.Exists(imgDir)) return new string[0];
            return Directory.GetFiles(imgDir, "*.bin").Where(f => ValidImageId(Path.GetFileNameWithoutExtension(f)));
        }

        /// <summary>Checks the PIN again, then writes everything into one encrypted transfer file.</summary>
        JObj PrepareTransfer(string pin)
        {
            if (dataKey == null) return JObj.Err("locked");
            var v = Verify(pin);
            if (!v.IsOk) return v;
            Parsed p = Parse(File.ReadAllBytes(file));
            if (p.Kdf.Legacy) return JObj.Err("upgrade_first");
            byte[] plain = DecryptBody(dataKey, p);
            var ids = ImageFiles().Select(f => Path.GetFileNameWithoutExtension(f)).ToList();
            var meta = new JObj().Put("device", Device()).Put("created", NowMs()).Put("app", "1.3").Put("theme", ThemePref()).Put("images", ids.Count);
            DeleteTransferFiles();
            Directory.CreateDirectory(transferDir);
            string output = Path.Combine(transferDir, "transfer.pnt");
            try
            {
                using (var fs = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
                    Transfer.Write(fs, pin, ARGON, meta.ToString(), Encoding.UTF8.GetString(plain), Json.Write(AllLog()), ids, ReadImage);
            }
            finally { Bytes.Wipe(plain); }
            transferFile = output;
            Log("Transfer file created");
            return JObj.Ok().Put("bytes", new FileInfo(output).Length).Put("images", ids.Count);
        }

        /// <summary>Saves the transfer file and a copy of this app into a folder the person picked (USB stick, another drive…).</summary>
        public void WriteTransferTo(string dir)
        {
            Post(() =>
            {
                bool ok = false;
                try
                {
                    if (dataKey == null || transferFile == null) throw new IOException("nothing to save");
                    File.Copy(transferFile, Path.Combine(dir, TransferName()), true);
                    File.Copy(AppGuard.ExePath, Path.Combine(dir, "LocalNote.exe"), true);
                    ok = true;
                    Log("Transfer files saved to a folder");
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
                json = JObj.Ok().Put("name", name).Put("pinLength", restoreHeader.PinLength).ToString();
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
            public RestoreSink(Vault v) { vault = v; }
            public void Meta(string json) { MetaJson = json; }
            public void Data(string json) { DataJson = json; }
            public void Log(string json) { LogJson = json; }
            public void Image(string id, byte[] bytes) { if (!ValidImageId(id)) return; vault.StoreImage(id, bytes); Stored.Add(id); }
        }

        JObj RestoreTransfer(string pin)
        {
            if (File.Exists(file)) return JObj.Err("exists");
            if (restorePath == null || restoreHeader == null) return JObj.Err("no_file");
            if (pin == null || !Regex.IsMatch(pin, "^[0-9]+\\z") || pin.Length != restoreHeader.PinLength) return JObj.Err("bad_pin");
            Stream input;
            try { input = File.OpenRead(restorePath); } catch { return JObj.Err("no_file"); }
            JObj r = RestoreFrom(input, pin);
            if (!r.IsOk) return r;
            bool deleted = false;
            try { File.Delete(restorePath); deleted = !File.Exists(restorePath); } catch { }
            restorePath = null; restoreHeader = null;
            return r.Put("deleted", deleted);
        }

        /// <summary>The restore itself, given the transfer file's bytes. Closes the stream.</summary>
        public JObj RestoreFrom(Stream input, string pin)
        {
            if (File.Exists(file)) { input.Dispose(); return JObj.Err("exists"); }
            byte[] key = Rand.Bytes(32);
            LockNow();
            dataKey = key; // images are encrypted with this key as they're restored
            var sink = new RestoreSink(this);
            string failure = null;
            try
            {
                Transfer.Read(new BufferedStream(input, 1 << 16), pin, sink);
                if (sink.DataJson == null) failure = "damaged";
            }
            catch (Transfer.WrongPin) { failure = "wrong_pin"; }
            catch (Exception) { failure = "damaged"; }
            finally { input.Dispose(); }
            dataKey = null; // don't let LockNow() wipe the key we still need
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
            try
            {
                var m = Json.Obj(sink.MetaJson ?? "{}");
                from = Json.Str(m, "device", from);
                string theme = Json.Str(m, "theme", "");
                if (theme == "light" || theme == "dark" || theme == "system") { var pr = Prefs(); pr["theme"] = theme; SavePrefs(pr); host.ThemeChanged(theme); }
            }
            catch { }
            try { WriteMainLog(sink.LogJson == null ? new List<object>() : ((object[])Json.Parse(sink.LogJson)).ToList()); } catch { } // dataKey is set by Create above
            Log("Restored from a transfer (from " + from + ")");
            return JObj.Ok().Put("data", sink.DataJson).Put("from", from).Put("images", sink.Stored.Count);
        }

        /// <summary>Deletes every note, image, the log and the TPM keys. Used by Erase and by deleting the app.</summary>
        public void Erase()
        {
            string tpmKey = null, helloKey = null;
            try { if (File.Exists(file)) { var p = Parse(File.ReadAllBytes(file)); tpmKey = TpmKeyName(p); helloKey = HelloKeyName(p); } } catch { }
            LockNow();
            pendingImport = null; pendingExport = null;
            Log("All notes erased");
            AppGuard.DataWrite(Dir, () =>
            {
                if (Directory.Exists(imgDir)) foreach (var f in Directory.GetFiles(imgDir)) { try { File.Delete(f); } catch { } }
                try { File.Delete(file); } catch { }
                try { File.Delete(tmp); } catch { }
            });
            if (tpmKey != null) TryDeleteTpmKey(tpmKey);
            if (helloKey != null) TryDeleteHelloKey(helloKey);
            ResetFailures();
        }

        /// <summary>Used when the app itself is deleted: also removes the log and its TPM key.</summary>
        public void EraseEverything()
        {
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

        /// <summary>The PIN-layer key, mixed with the Windows Hello secret when there is one.</summary>
        static byte[] InnerKey(byte[] pinKey, byte[] hello)
        {
            using (var m = new HMACSHA256(pinKey)) return m.ComputeHash(Bytes.Concat(Encoding.ASCII.GetBytes("LocalNote Windows Hello v1"), hello));
        }

        /// <summary>hello and hp: keyMode 3 (Windows Hello); both null for keyMode 2.</summary>
        Wrapped Wrap(string pin, byte[] salt, Kdf kdf, byte[] key, byte[] hello, HelloPart hp)
        {
            byte[] pinKey = Derive(pin, salt, kdf);
            byte[] k = hello != null ? InnerKey(pinKey, hello) : (byte[])pinKey.Clone();
            try
            {
                byte[] iv = Rand.Bytes(12);
                byte[] inner = Bytes.Concat(iv, AesGcm.Encrypt(k, iv, MAGIC, key));
                if (!Tpm.Available())
                {
                    if (hello != null) throw new KeystoreException("keystore"); // never drop to PIN-only with Windows Hello on
                    return new Wrapped { Mode = MODE_PIN_ONLY, Blob = inner }; // PC without a TPM: PIN layer only (shown in Settings)
                }
                // With a TPM present, never fall back silently: a TPM time-out must not quietly weaken the vault.
                string name = "LocalNote-vault-" + Rand.Hex(Rand.Bytes(8));
                try
                {
                    Tpm.Create(name, TpmAuth(pinKey));
                    byte[] rsa = Tpm.Encrypt(name, inner);
                    byte[] n = Encoding.ASCII.GetBytes(name);
                    byte[] tpm = Bytes.Concat(new[] { (byte)n.Length }, n, rsa);
                    if (hp == null) return new Wrapped { Mode = MODE_TPM, Blob = tpm };
                    return new Wrapped { Mode = MODE_TPM_HELLO, Blob = JoinHello(tpm, hp) };
                }
                catch (Tpm.TpmException e)
                {
                    TryDeleteTpmKey(name);
                    throw new KeystoreException(e.LockedOut ? "tpm_locked" : "keystore");
                }
            }
            finally { Bytes.Wipe(pinKey); Bytes.Wipe(k); }
        }

        static byte[] JoinHello(byte[] tpm, HelloPart hp)
        {
            var o = new MemoryStream();
            Bytes.PutShort(o, tpm.Length); o.Write(tpm, 0, tpm.Length);
            byte[] n = Encoding.UTF8.GetBytes(hp.Name);
            o.WriteByte((byte)n.Length); o.Write(n, 0, n.Length);
            Bytes.PutShort(o, hp.Ct.Length); o.Write(hp.Ct, 0, hp.Ct.Length);
            o.Write(hp.RecSalt, 0, 16); o.Write(hp.RecIv, 0, 12); o.Write(hp.RecCt, 0, hp.RecCt.Length);
            return o.ToArray();
        }

        static int Short(byte[] b, int pos) { return (b[pos] << 8) | b[pos + 1]; }

        /// <summary>The TPM blob (name + RSA), on its own in keyMode 2 and first in keyMode 3.</summary>
        static byte[] TpmPart(Parsed p) { return p.Mode == MODE_TPM_HELLO ? Bytes.Slice(p.Wrapped, 2, Short(p.Wrapped, 0)) : p.Wrapped; }

        static HelloPart HelloOf(Parsed p)
        {
            byte[] w = p.Wrapped;
            int pos = 2 + Short(w, 0);
            int nl = w[pos++]; string name = Encoding.UTF8.GetString(w, pos, nl); pos += nl;
            int cl = Short(w, pos); pos += 2;
            var hp = new HelloPart { Name = name, Ct = Bytes.Slice(w, pos, cl) }; pos += cl;
            hp.RecSalt = Bytes.Slice(w, pos, 16); hp.RecIv = Bytes.Slice(w, pos + 16, 12); pos += 28;
            if (w.Length - pos < 17) throw new IOException("bad header");
            hp.RecCt = Bytes.Slice(w, pos, w.Length - pos);
            return hp;
        }

        static string HelloKeyName(Parsed p) { return p.Mode == MODE_TPM_HELLO ? HelloOf(p).Name : null; }

        void TryDeleteHelloKey(string name) { try { Second.Delete(name); } catch { } }

        static void SplitTpmBlob(byte[] blob, out string name, out byte[] rsa)
        {
            int n = blob[0];
            name = Encoding.ASCII.GetString(blob, 1, n);
            rsa = Bytes.Slice(blob, 1 + n, blob.Length - 1 - n);
        }

        static string TpmKeyName(Parsed p)
        {
            if (p.Mode != MODE_TPM && p.Mode != MODE_TPM_HELLO) return null;
            string name; byte[] rsa; SplitTpmBlob(TpmPart(p), out name, out rsa);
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
            byte[] ct = AesGcm.Encrypt(dataKey, iv, header, plain);
            Commit(file, Bytes.Concat(header, iv, ct));
        }

        static byte[] DecryptBody(byte[] key, Parsed p) { return AesGcm.Decrypt(key, p.Iv, p.Header, p.Body); }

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
        public byte[] ReadImage(string id)
        {
            if (dataKey == null) throw new InvalidOperationException("locked");
            if (!ValidImageId(id)) throw new IOException("bad id");
            byte[] all = File.ReadAllBytes(Path.Combine(imgDir, id + ".bin"));
            if (all.Length < 32 || !Bytes.StartsWith(all, IMG_MAGIC)) throw new IOException("not an image file");
            return AesGcm.Decrypt(dataKey, Bytes.Slice(all, 4, 12), Bytes.Concat(IMG_MAGIC, Encoding.ASCII.GetBytes(id)), all, 16);
        }

        string StoreImage(byte[] plain) { return StoreImage(Rand.Hex(Rand.Bytes(8)), plain); }

        string StoreImage(string id, byte[] plain)
        {
            if (dataKey == null) throw new InvalidOperationException("locked");
            if (!ValidImageId(id)) throw new IOException("bad id");
            AppGuard.DataWrite(Dir, () => { Directory.CreateDirectory(imgDir); AppGuard.ProtectDir(imgDir); });
            byte[] iv = Rand.Bytes(12);
            byte[] ct = AesGcm.Encrypt(dataKey, iv, Bytes.Concat(IMG_MAGIC, Encoding.ASCII.GetBytes(id)), plain);
            Commit(Path.Combine(imgDir, id + ".bin"), Bytes.Concat(IMG_MAGIC, iv, ct));
            return id;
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
                        if (dataKey == null || new FileInfo(p).Length > Importer.MAX_FILE_BYTES) { failed++; continue; }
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
                if (dataKey == null) { AppendPending(entry); return; }   // locked: buffer it under the no-PIN key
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

        List<object> ReadMainLog() { return ReadLogFile(mainLogFile, dataKey); }
        void WriteMainLog(List<object> arr) { WriteLogFile(mainLogFile, dataKey, arr); }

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

        static byte[] BuildHeader(byte[] salt, Kdf kdf, Wrapped w)
        {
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
    }
}

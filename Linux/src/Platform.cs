using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

namespace LocalNote
{
    /// <summary>
    /// Where the app keeps its files and how they're protected on Linux: owner-only permissions (0700 folders, 0600 files)
    /// under $XDG_DATA_HOME/LocalNote. Windows' ACL tricks (deny delete, no new files) have no Linux equivalent for a normal user.
    /// </summary>
    static class AppGuard
    {
        public static readonly string Root = Path.Combine(XdgData(), "LocalNote");
        public static readonly string DataDir = Path.Combine(Root, "data"), CacheDir = Path.Combine(Root, "cache");
        public static string ExePath { get { return Environment.ProcessPath; } }

        static string XdgData()
        {
            string x = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
            return !string.IsNullOrEmpty(x) && Path.IsPathRooted(x) ? x : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        }

        const UnixFileMode DirMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, FileMode600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        public static void PrepareDirs()
        {
            foreach (var d in new[] { Root, DataDir, CacheDir }) { Directory.CreateDirectory(d); ProtectDir(d); }
        }

        public static void ProtectDir(string d) { if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(d, DirMode); }
        public static void ProtectFile(string f) { if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(f, FileMode600); }

        /// <summary>Windows lifts its ACLs around a write; Linux permissions don't block the owner, so this just runs it.</summary>
        public static void DataWrite(string dataDir, Action a) { a(); }

        /// <summary>rename(2): atomic, so a crash leaves either the old file or the new one.</summary>
        public static void ReplaceFile(string tmp, string target) { File.Move(tmp, target, true); }

        /// <summary>Deleting the app: every note, the log, the data folder and the program file itself.</summary>
        public static void Uninstall(Vault vault)
        {
            vault.EraseEverything();
            try { Directory.Delete(Root, true); } catch { }
            try { File.Delete(Path.Combine(XdgData(), "applications", "localnote.desktop")); } catch { }
            try { File.Delete(ExePath); } catch { }
        }
    }

    /// <summary>
    /// The Linux version doesn't use the TPM yet, so vaults are PIN-only with the heavier Argon2id (Vault.ARGON_NO_TPM),
    /// and the page says "Reduced protection". Same shape as the Windows class so Vault.cs stays the same.
    /// </summary>
    static class Tpm
    {
        public class TpmException : Exception
        {
            public readonly bool AuthFailed = false, LockedOut = false; // no TPM, so never
            public TpmException(string m) : base(m) { }
        }

        public static bool Available() { return false; }
        public static void Create(string name, string auth) { throw new TpmException("no TPM support on Linux"); }
        public static byte[] Encrypt(string name, byte[] data) { throw new TpmException("no TPM support on Linux"); }
        public static byte[] Decrypt(string name, string auth, byte[] data) { throw new TpmException("no TPM support on Linux"); }
        public static void Delete(string name) { }
    }

    /// <summary>
    /// What Linux does with memory and the disk outside the app, for Settings: while unlocked, note text can be swapped out
    /// (or hibernated into swap), and only disk or swap encryption covers that. Read from /proc and /sys, no root needed.
    /// </summary>
    static class PcCheck
    {
        public static Dictionary<string, object> Status()
        {
            return new Dictionary<string, object> { { "disk", Disk(AppGuard.DataDir) }, { "swap", Swap() }, { "session", Session() }, { "ptrace", Ptrace() } };
        }

        /// <summary>"wayland" (apps can't read each other's keys or screen), "x11" (any app can) or "unknown".</summary>
        internal static string Session()
        {
            string t = Environment.GetEnvironmentVariable("XDG_SESSION_TYPE");
            if (t == "wayland" || t == "x11") return t;
            return !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")) ? "wayland" : !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")) ? "x11" : "unknown";
        }

        /// <summary>Yama's ptrace_scope: 0 = any program of yours may attach to another (incl. WebKit's processes, which hold the page), 1+ = only parents/admins; "none" if Yama is off.</summary>
        internal static string Ptrace()
        {
            try { return File.ReadAllText("/proc/sys/kernel/yama/ptrace_scope").Trim(); } catch { return "none"; }
        }

        /// <summary>"on", "off" or "unknown" for the drive holding the notes: LUKS (dm-crypt, also under LVM) or an ecryptfs/fscrypt home.</summary>
        internal static string Disk(string path)
        {
            try
            {
                string best = null, dev = null, type = null;
                foreach (var line in File.ReadLines("/proc/mounts"))
                {
                    var f = line.Split(' ');
                    if (f.Length < 3) continue;
                    string mnt = f[1].Replace("\\040", " ");
                    if ((path == mnt || path.StartsWith(mnt.TrimEnd('/') + "/")) && (best == null || mnt.Length >= best.Length)) { best = mnt; dev = f[0]; type = f[2]; }
                }
                if (type == "ecryptfs") return "on";
                if (dev == null || !dev.StartsWith("/dev/")) return "unknown"; // tmpfs, network, fuse…
                string name = Path.GetFileName(new FileInfo(dev).ResolveLinkTarget(true)?.FullName ?? dev);
                if (Crypt(name, 0)) return "on";
                return Directory.Exists("/sys/class/block/" + name) ? "off" : "unknown";
            }
            catch { return "unknown"; }
        }

        static bool Crypt(string block, int depth)
        {
            if (depth > 8) return false;
            string sys = "/sys/class/block/" + block;
            try { if (File.Exists(sys + "/dm/uuid") && File.ReadAllText(sys + "/dm/uuid").StartsWith("CRYPT-")) return true; } catch { }
            try { if (Directory.Exists(sys + "/slaves")) return Directory.GetFileSystemEntries(sys + "/slaves").Any(s => Crypt(Path.GetFileName(s), depth + 1)); } catch { }
            return false;
        }

        /// <summary>"none", "safe" (every swap is zram, in memory, or dm-crypt) or "plain".</summary>
        internal static string Swap()
        {
            try
            {
                var swaps = File.ReadLines("/proc/swaps").Skip(1).Select(l => l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)).Where(f => f.Length > 0).Select(f => f[0]).ToList();
                if (swaps.Count == 0) return "none";
                foreach (var s in swaps)
                {
                    if (!s.StartsWith("/dev/")) return "plain"; // a swap file: on whatever drive holds it
                    string name = Path.GetFileName(new FileInfo(s).ResolveLinkTarget(true)?.FullName ?? s);
                    if (!name.StartsWith("zram") && !Crypt(name, 0)) return "plain";
                }
                return "safe";
            }
            catch { return "unknown"; }
        }
    }

    /// <summary>
    /// Copies transfer files to and from an Android phone plugged in by USB in "File transfer" mode, through the GVfs MTP
    /// mount that GNOME (and other GVfs desktops) make under /run/user/&lt;uid&gt;/gvfs when the phone is plugged in.
    /// Puts files in, and reads them from, the phone's Download folder, where the phone app saves and looks for them.
    /// shortcut: GVfs only (KDE's kio-mtp has no folder to write to); the page then asks to copy the file by hand.
    /// </summary>
    static class PhoneLink
    {
        [DllImport("libc")] static extern uint getuid();

        /// <summary>The Download folder of the first phone mounted by GVfs, or a status code the page understands.</summary>
        static string PhoneDownloads(out string error)
        {
            error = null;
            string gvfs = "/run/user/" + getuid() + "/gvfs";
            var phone = Directory.Exists(gvfs) ? Directory.GetDirectories(gvfs, "mtp:*").FirstOrDefault() : null;
            if (phone == null) { error = "no_device"; return null; }
            string[] storages;
            try { storages = Directory.GetDirectories(phone); } catch { storages = new string[0]; }
            if (storages.Length == 0) { error = "no_storage"; return null; } // locked, or USB set to "charging only"
            foreach (var s in storages)
            {
                try { var d = Directory.GetDirectories(s).FirstOrDefault(x => string.Equals(Path.GetFileName(x), "Download", StringComparison.OrdinalIgnoreCase)); if (d != null) return d; } catch { }
            }
            error = "no_storage";
            return null;
        }

        public static string SendToPhone(string localFile, string name)
        {
            try
            {
                string err, dl = PhoneDownloads(out err);
                if (dl == null) return err;
                File.Copy(localFile, Path.Combine(dl, name), true);
                return new FileInfo(Path.Combine(dl, name)).Length >= new FileInfo(localFile).Length ? "ok" : "send_failed";
            }
            catch { return "send_failed"; }
        }

        /// <summary>Copies the newest transfer file from the phone's Download folder. Returns a local path, or "!code".</summary>
        public static string FetchNewestTransfer(string localDir)
        {
            try
            {
                Directory.CreateDirectory(localDir);
                foreach (var old in Directory.GetFiles(localDir, "*.pnt")) File.Delete(old);
                string err, dl = PhoneDownloads(out err);
                if (dl == null) return "!" + err;
                var best = new DirectoryInfo(dl).GetFiles().Where(f => f.Name.IndexOf("Private Notes transfer", StringComparison.OrdinalIgnoreCase) >= 0)
                    .OrderByDescending(f => f.LastWriteTimeUtc).FirstOrDefault();
                if (best == null) return "!no_file";
                string p = Path.Combine(localDir, best.Name.EndsWith(".pnt", StringComparison.OrdinalIgnoreCase) ? best.Name : best.Name + ".pnt");
                best.CopyTo(p, true);
                return p;
            }
            catch { return "!copy_failed"; }
        }
    }

    /// <summary>What a LocalNote process may start with (Program restarts itself to get exactly this).</summary>
    static class StartEnv
    {
        /// <summary>
        /// Environment variables are a way in: any program running as you can set them (~/.profile, a .desktop file), and dozens
        /// make a process load code or send data elsewhere (LD_PRELOAD, GTK/GIO/GStreamer modules, GTK_IM_MODULE_FILE, an IBus
        /// address that receives every keystroke, GL/VA/Vulkan driver paths, GCONV_PATH, WebKit's remote inspector, .NET startup
        /// hooks). A list of bad names always misses some (0.1.0's did), so only these pass, plus the fixed values below.
        /// </summary>
        public static readonly string[] Allowed = { "HOME", "USER", "LOGNAME", "PATH", "SHELL", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
            "LANG", "LANGUAGE", "TZ", "GDK_SCALE", "GDK_DPI_SCALE", "XCURSOR_THEME", "XCURSOR_SIZE" };

        public static bool IsAllowed(string k) { return Allowed.Contains(k) || k.StartsWith("XDG_", StringComparison.Ordinal) || k.StartsWith("LC_", StringComparison.Ordinal); }

        /// <summary>Set on every start (the clean copy checks they're exactly this).</summary>
        public static Dictionary<string, string> Fixed()
        {
            // GStreamer (WebKit's media) also loads plugins from ~/.local/share/gstreamer-1.0/plugins unless the system path is set.
            string gst = string.Join(":", new[] { "/usr/lib/x86_64-linux-gnu/gstreamer-1.0", "/usr/lib64/gstreamer-1.0", "/usr/lib/gstreamer-1.0" }.Where(Directory.Exists));
            return new Dictionary<string, string>
            {
                { "DOTNET_EnableDiagnostics", "0" },             // no diagnostics socket (memory dumps, tracing) for other programs to connect to
                { "NO_AT_BRIDGE", "1" },                         // no accessibility bridge: other programs can't read the window's text through AT-SPI
                { "GTK_IM_MODULE", "gtk-im-context-simple" },    // GTK's own input: no IBus/Fcitx (they see every keystroke), at the cost of CJK input methods
                { "GST_PLUGIN_SYSTEM_PATH", gst.Length > 0 ? gst : "/usr/lib/gstreamer-1.0" },
                { "GST_REGISTRY", Path.Combine(AppGuard.CacheDir, "gst-registry.bin") }, // its own plugin cache, not one in ~/.cache that names other files
                { "VK_LOADER_LAYERS_DISABLE", "~implicit~" },    // no Vulkan layers from ~/.local/share/vulkan
            };
        }

        public static bool NeedsRestart(System.Collections.IDictionary env, Dictionary<string, string> fixedEnv)
        {
            return env.Keys.Cast<string>().Any(k => !IsAllowed(k) && !fixedEnv.ContainsKey(k)) || fixedEnv.Any(kv => (string)env[kv.Key] != kv.Value);
        }
    }
}

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace PrivateNotes
{
    /// <summary>
    /// Keeps the app and its data where they are unless the PIN is given.
    /// - The app lives in its own "Private Notes" folder. The folder and the exe carry "deny delete" permissions,
    ///   so Explorer, del, rd and Remove-Item refuse to delete or move them, and the exe can't be overwritten.
    /// - An Explorer add-in (copy hook) catches deleting, moving or renaming that folder in Explorer and asks for
    ///   the PIN first; with the right PIN the protection is lifted for that one operation.
    /// - The data folder under %LOCALAPPDATA% is protected the same way; the app lifts it only for its own writes.
    /// - The registered location is remembered. A copy of the app elsewhere opens as a copy, without the notes;
    ///   an app moved by other means asks for the PIN before it carries on.
    /// The owner of the files (or an administrator) can still edit the permissions by hand: this stops casual
    /// deletion, while the encryption keeps the notes unreadable whatever happens to the files.
    /// </summary>
    static class AppGuard
    {
        public enum Launch { Normal, Copy, Moved }

        public static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivateNotes");
        public static readonly string DataDir = Path.Combine(Root, "data"), CacheDir = Path.Combine(Root, "cache"), WebDir = Path.Combine(Root, "webview"), BinDir = Path.Combine(Root, "bin");
        static readonly string RegFile = Path.Combine(DataDir, "app.json");
        public const string FolderName = "Private Notes", ExeName = "PrivateNotes.exe";
        public const string CopyHookClsid = "{6F1E5B0E-6C3B-4E7A-9C51-3D7A0B5C2A41}";

        public static string ExePath { get { return Path.GetFullPath(Assembly.GetEntryAssembly().Location); } }
        public static string AppDir { get { return Path.GetDirectoryName(ExePath); } }

        static readonly SecurityIdentifier Everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        const FileSystemRights DirDeny = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
        const FileSystemRights ExeDeny = FileSystemRights.Delete | FileSystemRights.WriteData | FileSystemRights.AppendData;

        // ---------------------------------------------------------------- permissions

        static void Deny(string path, bool dir, FileSystemRights rights)
        {
            try
            {
                var rule = new FileSystemAccessRule(Everyone, rights, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny);
                if (dir) { var s = Directory.GetAccessControl(path); s.AddAccessRule(rule); Directory.SetAccessControl(path, s); }
                else { var s = File.GetAccessControl(path); s.AddAccessRule(rule); File.SetAccessControl(path, s); }
            }
            catch { /* FAT drives and odd shares have no permissions: the protection just isn't there */ }
        }

        static void Allow(string path, bool dir)
        {
            try
            {
                var any = new FileSystemAccessRule(Everyone, FileSystemRights.FullControl, AccessControlType.Deny);
                if (dir) { if (!Directory.Exists(path)) return; var s = Directory.GetAccessControl(path); s.RemoveAccessRuleAll(any); Directory.SetAccessControl(path, s); }
                else { if (!File.Exists(path)) return; var s = File.GetAccessControl(path); s.RemoveAccessRuleAll(any); File.SetAccessControl(path, s); }
            }
            catch { }
        }

        public static void ProtectFile(string f) { Deny(f, false, FileSystemRights.Delete); }
        public static void ProtectDir(string d) { Deny(d, true, DirDeny); }

        static readonly object gate = new object();
        static int depth;

        /// <summary>Runs a write to the data folder with its folder-level protection briefly lifted (files keep theirs).</summary>
        public static void DataWrite(string dataDir, Action a)
        {
            lock (gate)
            {
                string img = Path.Combine(dataDir, "images");
                if (depth++ == 0) { Allow(dataDir, true); Allow(img, true); }
                try { a(); }
                finally
                {
                    if (--depth == 0) { Deny(dataDir, true, DirDeny); if (Directory.Exists(img)) Deny(img, true, DirDeny); }
                }
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool MoveFileEx(string from, string to, int flags);

        /// <summary>Atomically swaps a finished temporary file into place.</summary>
        public static void ReplaceFile(string tmp, string target)
        {
            if (!MoveFileEx(tmp, target, 1 | 8 /* REPLACE_EXISTING | WRITE_THROUGH */)) throw new IOException("replace failed: " + Marshal.GetLastWin32Error());
        }

        // No new files in the app folder either: a DLL dropped next to the exe (e.g. mscoree.dll, not a KnownDLL) would load into the app.
        public static void ProtectApp(string dir, string exe) { Deny(dir, true, DirDeny | FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories); Deny(exe, false, ExeDeny); }
        public static void UnprotectApp(string dir, string exe) { Allow(dir, true); Allow(exe, false); }

        public static void UnprotectData(string dir)
        {
            if (!Directory.Exists(dir)) return;
            Allow(dir, true);
            foreach (var d in Directory.GetDirectories(dir, "*", SearchOption.AllDirectories)) Allow(d, true);
            foreach (var f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories)) Allow(f, false);
        }

        // ---------------------------------------------------------------- registration

        public static string RegisteredExe()
        {
            try { return Json.Str(Json.Obj(File.ReadAllText(RegFile)), "exe"); } catch { return null; }
        }

        public static void Register(string exe)
        {
            Directory.CreateDirectory(DataDir);
            DataWrite(DataDir, () =>
            {
                string t = RegFile + ".tmp";
                File.WriteAllText(t, Json.Write(new System.Collections.Generic.Dictionary<string, object> { { "exe", exe } }));
                ReplaceFile(t, RegFile);
                ProtectFile(RegFile);
            });
        }

        static bool Same(string a, string b) { return a != null && b != null && string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase); }

        public static Launch Check()
        {
            string reg = RegisteredExe();
            if (reg == null) { Register(ExePath); return Launch.Normal; }
            if (Same(reg, ExePath)) return Launch.Normal;
            return File.Exists(reg) ? Launch.Copy : Launch.Moved;
        }

        /// <summary>After the PIN confirmed a move done outside the app (or Explorer's move was approved).</summary>
        public static void AcceptNewLocation() { Register(ExePath); ProtectApp(AppDir, ExePath); }

        // ---------------------------------------------------------------- first run: give the app its own folder

        static bool SupportsAcl(string dir)
        {
            try
            {
                if (dir.StartsWith(@"\\")) return false;
                string fmt = new DriveInfo(Path.GetPathRoot(dir)).DriveFormat;
                return fmt == "NTFS" || fmt == "ReFS";
            }
            catch { return false; }
        }

        static bool IsOwnFolder(string dir)
        {
            if (!Path.GetFileName(dir).StartsWith(FolderName, StringComparison.OrdinalIgnoreCase)) return false;
            return Directory.GetFileSystemEntries(dir).All(p => Same(p, ExePath) || Path.GetFileName(p).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Makes sure this exe sits alone in a "Private Notes" folder on an NTFS drive (needed for the delete protection,
        /// which would otherwise land on a shared folder like the Desktop). Returns false when it relaunched from there.
        /// </summary>
        public static bool EnsureOwnFolder()
        {
            string dir = AppDir;
            if (IsOwnFolder(dir) && SupportsAcl(dir)) return true;
            string parent = SupportsAcl(dir) ? dir : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string target = Path.Combine(parent, FolderName);
            for (int n = 2; Directory.Exists(target) && Directory.GetFileSystemEntries(target).Length > 0; n++) target = Path.Combine(parent, FolderName + " (" + n + ")");
            Directory.CreateDirectory(target);
            string exe = Path.Combine(target, ExeName);
            File.Copy(ExePath, exe, true);
            MessageBox.Show("Private Notes needs a folder of its own, so it can stop the app being deleted or moved without your PIN.\n\nIt now lives here:\n" + target +
                "\n\nUse it from that folder from now on (you can pin it to Start or the taskbar). This copy will remove itself.", "Private Notes", MessageBoxButtons.OK, MessageBoxIcon.Information);
            Process.Start(new ProcessStartInfo(exe, "--cleanup " + Process.GetCurrentProcess().Id + " \"" + ExePath + "\"") { UseShellExecute = false, WorkingDirectory = target });
            return false;
        }

        /// <summary>Deletes the old copy left behind by a first-run relocation or an in-app move, once it has exited.</summary>
        public static void Cleanup(int pid, string oldExe)
        {
            try { using (var p = Process.GetProcessById(pid)) p.WaitForExit(15000); } catch { }
            string dir = Path.GetDirectoryName(oldExe);
            UnprotectApp(dir, oldExe);
            for (int i = 0; i < 10 && File.Exists(oldExe); i++) { try { File.Delete(oldExe); } catch { Thread.Sleep(500); } }
            try { if (Path.GetFileName(dir).StartsWith(FolderName, StringComparison.OrdinalIgnoreCase) && Directory.GetFileSystemEntries(dir).Length == 0) Directory.Delete(dir); } catch { }
        }

        // ---------------------------------------------------------------- move / delete from inside the app (PIN already checked)

        /// <summary>Asks for a new place, copies the app there, registers it and hands over. Returns true if this instance should exit.</summary>
        public static bool MoveInteractive(IWin32Window owner)
        {
            using (var d = new FolderBrowserDialog { Description = "Choose where to move Private Notes. A \"" + FolderName + "\" folder is created there.", ShowNewFolderButton = true })
            {
                if (d.ShowDialog(owner) != DialogResult.OK) return false;
                if (!SupportsAcl(d.SelectedPath))
                {
                    MessageBox.Show(owner, "That drive can't protect the app from being deleted (it isn't NTFS). Choose a folder on an NTFS drive, such as C: or D:.", "Private Notes", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return false;
                }
                string target = Path.Combine(d.SelectedPath, FolderName);
                if (Same(target, AppDir) || IsUnder(d.SelectedPath, AppDir))
                {
                    MessageBox.Show(owner, "Private Notes is already in that folder. Choose a different folder or drive to move it.", "Private Notes", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return false;
                }
                for (int n = 2; Directory.Exists(target) && Directory.GetFileSystemEntries(target).Length > 0; n++) target = Path.Combine(d.SelectedPath, FolderName + " (" + n + ")");
                Directory.CreateDirectory(target);
                string exe = Path.Combine(target, ExeName);
                File.Copy(ExePath, exe, true);
                Register(exe);
                Process.Start(new ProcessStartInfo(exe, "--cleanup " + Process.GetCurrentProcess().Id + " \"" + ExePath + "\"") { UseShellExecute = false, WorkingDirectory = target });
                return true;
            }
        }

        /// <summary>Deletes all notes, keys, the Explorer add-in and the app folder (after this process exits).</summary>
        public static void Uninstall(Vault vault, bool deleteAppFolder)
        {
            vault.EraseEverything();
            UnregisterCopyHook();
            try { WerRemoveExcludedApplication(ExeName, false); } catch { }
            UnprotectData(DataDir);
            UnprotectApp(AppDir, ExePath);
            foreach (var d in new[] { DataDir, CacheDir }) { try { Directory.Delete(d, true); } catch { } }
            // cmd waits for this process to exit (it holds the WebView2 loader and browser profile), then removes what's left.
            // shortcut: if Explorer has loaded the add-in DLL, that one file stays until the next sign-in.
            string script = "/c ping -n 3 127.0.0.1 >nul" + (deleteAppFolder ? " & rd /s /q \"" + AppDir + "\"" : "") + " & rd /s /q \"" + Root + "\"";
            // Working folder outside the app folder: a process's working folder can't be removed while it runs.
            Process.Start(new ProcessStartInfo("cmd.exe", script) { CreateNoWindow = true, UseShellExecute = false, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = Path.GetTempPath() });
        }

        /// <summary>Explorer's move/rename/delete of the app (or its data) was approved with the PIN: lift the protection for it.</summary>
        public static void ApproveExplorerOp(string op, string src, string dest, Vault vault)
        {
            string appDir = Path.GetDirectoryName(RegisteredExe() ?? ExePath);
            if (op == "delete") { Uninstall(vault, false); return; }
            // move or rename: work out where the app folder ends up
            UnprotectApp(appDir, Path.Combine(appDir, ExeName));
            string full = Path.GetFullPath(src).TrimEnd('\\');
            if (Same(full, Root) || IsUnder(Root, full)) { UnprotectData(DataDir); return; } // the data folder itself: Windows will just move it
            string newDir = appDir;
            if (!string.IsNullOrEmpty(dest))
            {
                string destFull = Path.GetFullPath(dest).TrimEnd('\\');
                if (op == "move" && Directory.Exists(destFull) && !Same(Path.GetFileName(destFull), Path.GetFileName(full))) destFull = Path.Combine(destFull, Path.GetFileName(full));
                newDir = destFull + appDir.Substring(full.Length);
            }
            Register(Path.Combine(newDir, ExeName));
        }

        public static bool IsUnder(string path, string ancestor)
        {
            string p = Path.GetFullPath(path).TrimEnd('\\') + "\\", a = Path.GetFullPath(ancestor).TrimEnd('\\') + "\\";
            return p.StartsWith(a, StringComparison.OrdinalIgnoreCase);
        }

        // ---------------------------------------------------------------- Explorer add-in (copy hook)

        /// <summary>Writes the add-in DLL next to the data and registers it for this user only (no admin needed).</summary>
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetProcessMitigationPolicy(int policy, ref int flags, int size);

        /// <summary>
        /// From now on only Microsoft-signed DLLs load into the app, and Windows' legacy injection points (global hook DLLs,
        /// AppInit_DLLs) are off: the usual ways malware gets code into a process. Can't be undone for the process.
        /// Side effect: third-party Explorer add-ons don't show in the app's file dialogs. Returns false if Windows refused either.
        /// </summary>
        public static bool HardenProcess()
        {
            int signedOnly = 1 /* MicrosoftSignedOnly */, noExtensionPoints = 1 /* DisableExtensionPoints */;
            bool a = SetProcessMitigationPolicy(8 /* ProcessSignaturePolicy */, ref signedOnly, 4);
            bool b = SetProcessMitigationPolicy(6 /* ProcessExtensionPointDisablePolicy */, ref noExtensionPoints, 4);
            return a && b;
        }

        [DllImport("wer.dll", CharSet = CharSet.Unicode)] static extern int WerAddExcludedApplication(string exe, bool allUsers);
        [DllImport("wer.dll", CharSet = CharSet.Unicode)] static extern int WerRemoveExcludedApplication(string exe, bool allUsers);

        /// <summary>No Windows Error Reporting for the app: a crash dump could hold the unlocked key or note text.</summary>
        public static void ExcludeFromCrashReports() { try { WerAddExcludedApplication(ExeName, false); } catch { } }

        public static void RegisterCopyHook()
        {
            try
            {
                Directory.CreateDirectory(BinDir);
                string dll = Path.Combine(BinDir, "PrivateNotes.CopyHook.dll");
                byte[] bytes = Resource("PrivateNotes.CopyHook.dll");
                if (!File.Exists(dll) || !File.ReadAllBytes(dll).SequenceEqual(bytes)) { try { File.WriteAllBytes(dll, bytes); } catch { /* loaded by Explorer: keep the old one */ } }
                string asmName = AssemblyName.GetAssemblyName(dll).FullName;
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Classes\CLSID\" + CopyHookClsid))
                {
                    k.SetValue("", "Private Notes protection");
                    using (var s = k.CreateSubKey("InprocServer32"))
                    {
                        s.SetValue("", "mscoree.dll"); s.SetValue("ThreadingModel", "Both");
                        s.SetValue("Class", "PrivateNotes.CopyHook"); s.SetValue("Assembly", asmName);
                        s.SetValue("RuntimeVersion", "v4.0.30319"); s.SetValue("CodeBase", "file:///" + dll.Replace('\\', '/')); // unescaped like regasm: "%20" makes COM activation fail
                    }
                }
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Classes\Directory\shellex\CopyHookHandlers\PrivateNotes")) k.SetValue("", CopyHookClsid);
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved")) k.SetValue(CopyHookClsid, "Private Notes protection");
            }
            catch { }
        }

        static void UnregisterCopyHook()
        {
            try
            {
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\Directory\shellex\CopyHookHandlers\PrivateNotes", false);
                Registry.CurrentUser.DeleteSubKeyTree(@"Software\Classes\CLSID\" + CopyHookClsid, false);
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved", true)) if (k != null) k.DeleteValue(CopyHookClsid, false);
            }
            catch { }
        }

        public static byte[] Resource(string name)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) return null;
                var m = new MemoryStream(); s.CopyTo(m); return m.ToArray();
            }
        }
    }
}

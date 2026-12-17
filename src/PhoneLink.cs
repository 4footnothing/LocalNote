using System;
using System.IO;
using System.Threading;

namespace PrivateNotes
{
    /// <summary>
    /// Copies transfer files to and from an Android phone plugged in by USB in "File transfer" mode, through the
    /// Windows Shell (the same route Explorer uses for phones: MTP). Puts files in, and reads them from, the phone's
    /// Download folder, which is where the Android app saves and looks for transfer files.
    /// </summary>
    static class PhoneLink
    {
        const string WPD = "{6ac27878-a6fa-4155-ba85-f98f491d4f33}"; // portable-device interface id in a phone's shell path
        const int NO_UI = 4 | 16 | 512 | 1024;

        /// <summary>Runs Shell automation on its own STA thread (the Shell objects require it).</summary>
        static T Sta<T>(Func<T> f)
        {
            T result = default(T); Exception err = null;
            var t = new Thread(() => { try { result = f(); } catch (Exception e) { err = e; } });
            t.SetApartmentState(ApartmentState.STA);
            t.Start(); t.Join();
            if (err != null) throw err;
            return result;
        }

        static dynamic Shell() { return Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application")); }

        /// <summary>The Download folder of the first connected phone, or a status code string.</summary>
        static object PhoneDownloads(dynamic shell)
        {
            dynamic pc = shell.NameSpace(17); // This PC
            dynamic phone = null;
            foreach (dynamic item in pc.Items())
            {
                string path = item.Path;
                if (path != null && path.IndexOf(WPD, StringComparison.OrdinalIgnoreCase) >= 0) { phone = item; break; }
            }
            if (phone == null) return "no_device";
            dynamic storages = phone.GetFolder.Items();
            if (storages.Count == 0) return "no_storage"; // locked, or USB set to "charging only"
            foreach (dynamic storage in storages)
            {
                if (!storage.IsFolder) continue;
                foreach (dynamic f in storage.GetFolder.Items())
                    if (f.IsFolder && string.Equals((string)f.Name, "Download", StringComparison.OrdinalIgnoreCase)) return f.GetFolder;
            }
            return "no_storage";
        }

        static dynamic Find(dynamic folder, string name)
        {
            foreach (dynamic f in folder.Items()) if (string.Equals((string)f.Name, name, StringComparison.OrdinalIgnoreCase) || string.Equals((string)f.Name, Path.GetFileNameWithoutExtension(name), StringComparison.OrdinalIgnoreCase)) return f;
            return null;
        }

        /// <summary>Copies the transfer file into the phone's Download folder. Returns "ok" or an error code the page understands.</summary>
        public static string SendToPhone(string localFile, string name)
        {
            string staging = Path.Combine(Path.GetDirectoryName(localFile), "send");
            try
            {
                Directory.CreateDirectory(staging);
                string named = Path.Combine(staging, name);
                File.Copy(localFile, named, true);
                return Sta(() =>
                {
                    dynamic shell = Shell();
                    object dl = PhoneDownloads(shell);
                    if (dl is string) return (string)dl;
                    dynamic folder = dl;
                    folder.CopyHere(named, NO_UI);
                    // Shell copies to phones in the background: wait until the file shows up there.
                    for (int i = 0; i < 600; i++)
                    {
                        Thread.Sleep(500);
                        dynamic got = Find(folder, name);
                        if (got != null && (long)got.Size >= new FileInfo(named).Length) return "ok";
                    }
                    return "send_failed";
                });
            }
            catch { return "send_failed"; }
            finally { try { Directory.Delete(staging, true); } catch { } }
        }

        /// <summary>Copies the newest Private Notes transfer file from the phone's Download folder. Returns a local path, or "!code".</summary>
        public static string FetchNewestTransfer(string localDir)
        {
            try
            {
                Directory.CreateDirectory(localDir);
                foreach (var old in Directory.GetFiles(localDir, "*.pnt")) File.Delete(old);
                return Sta(() =>
                {
                    dynamic shell = Shell();
                    object dl = PhoneDownloads(shell);
                    if (dl is string) return "!" + dl;
                    dynamic folder = dl, best = null;
                    DateTime bestTime = DateTime.MinValue;
                    foreach (dynamic f in folder.Items())
                    {
                        string n = f.Name;
                        if (f.IsFolder || n.IndexOf("Private Notes transfer", StringComparison.OrdinalIgnoreCase) < 0) continue;
                        DateTime t = f.ModifyDate;
                        if (best == null || t > bestTime) { best = f; bestTime = t; }
                    }
                    if (best == null) return "!no_file";
                    shell.NameSpace(localDir).CopyHere(best, NO_UI);
                    for (int i = 0; i < 600; i++)
                    {
                        Thread.Sleep(500);
                        var files = Directory.GetFiles(localDir);
                        if (files.Length > 0 && new FileInfo(files[0]).Length >= (long)best.Size)
                        {
                            Thread.Sleep(300);
                            string p = files[0];
                            if (!p.EndsWith(".pnt", StringComparison.OrdinalIgnoreCase)) { string q = p + ".pnt"; File.Move(p, q); p = q; }
                            return p;
                        }
                    }
                    return "!copy_failed";
                });
            }
            catch { return "!copy_failed"; }
        }
    }
}

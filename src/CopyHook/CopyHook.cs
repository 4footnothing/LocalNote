using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

[assembly: AssemblyVersion("1.0.0.0")]
[assembly: ComVisible(false)]

namespace PrivateNotes
{
    [ComImport, Guid("000214FC-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ICopyHookW
    {
        [PreserveSig]
        uint CopyCallback(IntPtr hwnd, uint wFunc, uint wFlags, [MarshalAs(UnmanagedType.LPWStr)] string src, uint srcAttribs, [MarshalAs(UnmanagedType.LPWStr)] string dest, uint destAttribs);
    }

    /// <summary>
    /// Explorer add-in. Explorer calls it before it moves, renames or deletes any folder. If the folder is (or contains)
    /// Private Notes or its data, it starts PrivateNotes.exe to ask "are you sure?" and for the PIN, and only lets
    /// Explorer go ahead if the PIN was right. Everything else (and every copy) is allowed straight away.
    /// </summary>
    [ComVisible(true), Guid("6F1E5B0E-6C3B-4E7A-9C51-3D7A0B5C2A41"), ClassInterface(ClassInterfaceType.None)]
    public sealed class CopyHook : ICopyHookW
    {
        const uint FO_MOVE = 1, FO_COPY = 2, FO_DELETE = 3, FO_RENAME = 4, IDYES = 6, IDNO = 7;

        [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int pid);

        static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivateNotes");

        public uint CopyCallback(IntPtr hwnd, uint wFunc, uint wFlags, string src, uint srcAttribs, string dest, uint destAttribs)
        {
            try
            {
                if (wFunc == FO_COPY || string.IsNullOrEmpty(src)) return IDYES;
                string exe = RegisteredExe();
                if (exe == null) return IDYES;
                string appDir = Path.GetDirectoryName(exe);
                if (!Touches(src, appDir) && !Touches(src, Root)) return IDYES;
                if (!File.Exists(exe)) return IDYES; // nothing to ask with
                string op = wFunc == FO_DELETE ? "delete" : wFunc == FO_RENAME ? "rename" : "move";
                var psi = new ProcessStartInfo(exe, "--approve " + op + " " + Q(src) + " " + Q(dest ?? "")) { UseShellExecute = false };
                using (var p = Process.Start(psi))
                {
                    AllowSetForegroundWindow(p.Id);
                    if (!p.WaitForExit(10 * 60 * 1000)) { try { p.Kill(); } catch { } return IDNO; }
                    return p.ExitCode == 0 ? IDYES : IDNO;
                }
            }
            catch { return IDYES; } // never break Explorer for other folders
        }

        static string Q(string s) { return "\"" + s.TrimEnd('\\') + "\""; }

        /// <summary>True if path is the protected folder or one of its parents.</summary>
        static bool Touches(string path, string protectedDir)
        {
            string p = Path.GetFullPath(path).TrimEnd('\\') + "\\", d = Path.GetFullPath(protectedDir).TrimEnd('\\') + "\\";
            return d.StartsWith(p, StringComparison.OrdinalIgnoreCase);
        }

        static string RegisteredExe()
        {
            string f = Path.Combine(Root, "data", "app.json");
            if (!File.Exists(f)) return null;
            var m = Regex.Match(File.ReadAllText(f), "\"exe\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
            return m.Success ? Regex.Unescape(m.Groups[1].Value) : null;
        }
    }
}

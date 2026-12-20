using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace LocalNote
{
    static class Program
    {
        [DllImport("libc", SetLastError = true)] static extern int prctl(int option, ulong a2, ulong a3, ulong a4, ulong a5);
        const int PR_SET_DUMPABLE = 4;

        /// <summary>
        /// Environment variables that make a process load or run code that isn't ours, or open it up: library preloads, GTK/GIO/
        /// GStreamer modules, WebKit's remote inspector (WEBKIT_INSPECTOR_SERVER, like the WebView2 variables on Windows, F18),
        /// .NET startup hooks and diagnostics. Any program running as you can set them (~/.profile, a .desktop file).
        /// </summary>
        static readonly string[] Unsafe = { "LD_", "GTK_MODULES", "GTK3_MODULES", "GTK_PATH", "GTK_EXE_PREFIX", "GTK_DATA_PREFIX", "GTK_DEBUG", "GDK_DEBUG",
            "GOBJECT_DEBUG", "GIO_EXTRA_MODULES", "GIO_MODULE_DIR", "GDK_PIXBUF_MODULE", "GST_", "WEBKIT_", "JSC_", "DOTNET_", "COMPlus_", "CORECLR_" };

        static bool IsUnsafe(string k) { return Unsafe.Any(p => k.StartsWith(p, StringComparison.Ordinal)); }

        static int Main(string[] args)
        {
            // The variables above take effect when a process starts (the .NET runtime and the dynamic loader read them before
            // Main), so clearing them here would be too late: start again without them. The clean copy doesn't restart.
            if (Environment.GetEnvironmentVariable("DOTNET_EnableDiagnostics") != "0" || Environment.GetEnvironmentVariable("NO_AT_BRIDGE") != "1"
                || Environment.GetEnvironmentVariables().Keys.Cast<string>().Any(k => IsUnsafe(k) && k != "DOTNET_EnableDiagnostics"))
                return StartClean(args);
            // No core dumps, and other programs of yours can't read this process's memory (ptrace, /proc/<pid>/mem): only root can (F26 on Windows).
            prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            N.Init();

            string[] relaunch = null;
            var files = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--relaunch" && i + 3 < args.Length) { relaunch = new[] { args[i + 1], args[i + 2], args[i + 3] }; i += 3; }
                else if (File.Exists(args[i])) files.Add(Path.GetFullPath(args[i]));
            }

            try { AppGuard.PrepareDirs(); }
            catch (Exception e) { Console.Error.WriteLine("LocalNote can't create its folder " + AppGuard.Root + ": " + e.Message); return 1; }

            // One window per user: a second launch hands its files to the first and exits. A relaunch waits for the old window to go.
            FileStream instanceLock = null;
            for (int tries = 0; instanceLock == null; tries++)
            {
                try { instanceLock = new FileStream(Path.Combine(AppGuard.Root, "instance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); } // .NET takes flock(LOCK_EX) for FileShare.None
                catch (IOException)
                {
                    if (relaunch != null && tries < 300) { Thread.Sleep(100); continue; }
                    Forward(files);
                    return 0;
                }
            }

            try
            {
                if (gtk_init_check() == 0) { Console.Error.WriteLine("LocalNote needs a graphical desktop (GTK 3 couldn't open the display)."); return 2; }
            }
            catch (DllNotFoundException e) { return Missing(e); }

            using (instanceLock)
            {
                MainWindow window;
                try { window = new MainWindow(files); }
                catch (DllNotFoundException e) { return Missing(e); }
                catch (EntryPointNotFoundException e) { return Missing(e); }
                Listen(window);
                window.Show(relaunch);
                N.gtk_main();
            }
            return 0;
        }

        static int gtk_init_check() { return N.gtk_init_check(IntPtr.Zero, IntPtr.Zero); }

        static int Missing(Exception e)
        {
            Console.Error.WriteLine("LocalNote needs GTK 3 and WebKitGTK. Install them with your package manager, for example:\n" +
                "  Ubuntu/Debian: sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0\n  Fedora: sudo dnf install gtk3 webkit2gtk4.1\n  Arch: sudo pacman -S gtk3 webkit2gtk-4.1\n(" + e.Message + ")");
            return 2;
        }

        static int StartClean(string[] args)
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath) { UseShellExecute = false };
            foreach (var a in args) psi.ArgumentList.Add(a);
            foreach (var k in psi.Environment.Keys.ToList()) if (IsUnsafe(k)) psi.Environment.Remove(k);
            psi.Environment["DOTNET_EnableDiagnostics"] = "0"; // no diagnostics socket (memory dumps, tracing) for other programs to connect to
            psi.Environment["NO_AT_BRIDGE"] = "1";             // no accessibility bridge: other programs can't read the window's text through AT-SPI
            try { Process.Start(psi).Dispose(); return 0; }
            catch (Exception e) { Console.Error.WriteLine("LocalNote couldn't restart itself: " + e.Message); return 1; }
        }

        // ---------------------------------------------------------------- second launches

        static string SocketPath()
        {
            string r = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR"); // per-user, mode 0700
            return Path.Combine(string.IsNullOrEmpty(r) || !Directory.Exists(r) ? AppGuard.Root : r, "LocalNote.sock");
        }

        static void Forward(List<string> files)
        {
            try
            {
                using (var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
                {
                    s.Connect(new UnixDomainSocketEndPoint(SocketPath()));
                    s.Send(Encoding.UTF8.GetBytes(string.Join("\n", files)));
                }
            }
            catch { Console.Error.WriteLine("LocalNote is already open."); }
        }

        static void Listen(MainWindow window)
        {
            string path = SocketPath();
            try
            {
                try { File.Delete(path); } catch { } // left by an instance that crashed; we hold the instance lock, so it isn't live
                var server = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                server.Bind(new UnixDomainSocketEndPoint(path));
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                server.Listen(4);
                new Thread(() =>
                {
                    while (true)
                    {
                        try
                        {
                            using (var c = server.Accept())
                            {
                                var buf = new MemoryStream(); var b = new byte[4096]; int n;
                                while ((n = c.Receive(b)) > 0 && buf.Length < 1 << 20) buf.Write(b, 0, n);
                                var files = Encoding.UTF8.GetString(buf.ToArray()).Split('\n').Where(f => f.Length > 0 && File.Exists(f)).ToList();
                                window.Forwarded(files);
                            }
                        }
                        catch { Thread.Sleep(200); }
                    }
                }) { IsBackground = true, Name = "forward" }.Start();
            }
            catch { } // no forwarding: a second launch just says LocalNote is already open
        }
    }
}

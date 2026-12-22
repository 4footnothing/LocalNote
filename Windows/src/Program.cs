using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

#if E2E
[assembly: AssemblyTitle("LocalNote - TEST BUILD, page readable by UI Automation, do not use for real notes")]
#else
[assembly: AssemblyTitle("LocalNote")]
#endif
[assembly: AssemblyProduct("LocalNote")]
[assembly: AssemblyVersion("0.13.2.0")]
[assembly: AssemblyFileVersion("0.13.2.0")]

namespace LocalNote
{
    static class Program
    {
        static readonly string User = Environment.UserName.Replace('\\', '_');
        static readonly string MutexName = "Local\\LocalNote-main-" + User, QuitEvent = "Local\\LocalNote-quit-" + User;

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindow(string cls, string title);
        [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, ref COPYDATASTRUCT l);
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
        [DllImport("user32.dll")] static extern bool SetProcessDpiAwarenessContext(IntPtr v);
        [DllImport("kernel32.dll")] static extern int SetErrorMode(int mode);
        const int SEM_FAILCRITICALERRORS = 1, SEM_NOGPFAULTERRORBOX = 2;
        [StructLayout(LayoutKind.Sequential)] struct COPYDATASTRUCT { public IntPtr dwData; public int cbData; public IntPtr lpData; }

        // .NET reads these from the environment and loads the named code into this process before Main runs, ahead of the
        // signed-DLL rule below (F44). Any program running as you can set them in HKCU\Environment. A profiler that has
        // already loaded can't be unloaded, so if one is named we clear the variables and hand off to a fresh copy, which the
        // CLR then starts without it; this (profiled) copy exits at once, never reaching the PIN or the vault.
        static readonly string[] ProfilerVars = {
            "COR_ENABLE_PROFILING", "COR_PROFILER", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64",
            "CORECLR_ENABLE_PROFILING", "CORECLR_PROFILER", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_32", "CORECLR_PROFILER_PATH_64", "DOTNET_STARTUP_HOOKS" };

        internal static bool ProfilerPresent()
        {
            foreach (var v in ProfilerVars) if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(v))) return true;
            return false;
        }

        static bool ClearProfilerAndRelaunch(string[] args)
        {
            if (!ProfilerPresent()) return false;
            foreach (var v in ProfilerVars) Environment.SetEnvironmentVariable(v, null); // the fresh copy inherits this cleaned environment
            try { Process.Start(new ProcessStartInfo(AppGuard.ExePath, string.Join(" ", args.Select(a => "\"" + a.Replace("\"", "\\\"") + "\""))) { UseShellExecute = false }); }
            catch { return false; } // couldn't hand off: keep running (still hardened, just couldn't shed the profiler)
            return true;
        }

        [STAThread]
        static int Main(string[] args)
        {
            if (ClearProfilerAndRelaunch(args)) return 0; // shed an injected profiler or startup hook before anything sensitive (F44)
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); // no Windows Error Reporting crash dump of this process: one could carry the key or notes (F6)
            AppGuard.HardenProcess(); // first, before anything loads a DLL (best effort: Windows 10+ always supports it)
            AppGuard.ShieldOwnProcess(); // and before any secret exists: no program running as you can read this process's memory
            Watchdog.ShieldOwnThreads(); // nor suspend or redirect one of its threads (F40); new threads are shielded by the watchdog as they appear
            // WebView2 takes settings from environment variables that any program running as you can set (HKCU\Environment):
            // extra browser arguments such as --remote-debugging-port (verified: it opened the unlocked page to DevTools),
            // another browser folder or profile. None of them is for us, so drop them all before WebView2 starts.
            foreach (string k in Environment.GetEnvironmentVariables().Keys.Cast<string>().ToList())
                if (k.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase) || k.StartsWith("COREWEBVIEW2_", StringComparison.OrdinalIgnoreCase)) Environment.SetEnvironmentVariable(k, null);
            // The WebView2 assemblies travel inside the exe, so the app stays a single file you can move around.
            AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
            {
                string name = new AssemblyName(e.Name).Name;
                byte[] b = name.StartsWith("Microsoft.Web.WebView2.") ? AppGuard.Resource(name + ".dll") : null;
                return b == null ? null : Assembly.Load(b);
            };
            try { SetProcessDpiAwarenessContext((IntPtr)(-4)); } catch { } // per-monitor v2
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            return Run(args);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static int Run(string[] args)
        {
            string[] approve = null, relaunch = null; string intruder = null; bool fresh = false, approveRun = false;
            var files = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if ((args[i] == "--approve" || args[i] == "--approve-run") && i + 3 < args.Length) { approveRun = args[i] == "--approve-run"; approve = new[] { args[i + 1], args[i + 2], args[i + 3] }; i += 3; }
                else if (args[i] == "--relaunch" && i + 4 < args.Length)
                {
                    // The previous window locked and handed over (see MainForm.Relaunch): wait until it has gone, so its memory is freed and its single-instance mutex released.
                    relaunch = new[] { args[i + 2], args[i + 3], args[i + 4] };
                    try { using (var p = Process.GetProcessById(int.Parse(args[i + 1]))) p.WaitForExit(30000); } catch { }
                    i += 4;
                }
                else if (args[i] == "--intruder" && i + 1 < args.Length) intruder = args[++i];
                else if (args[i] == "--fresh" && i + 1 < args.Length) { fresh = true; try { using (var p = Process.GetProcessById(int.Parse(args[++i]))) p.WaitForExit(30000); } catch { } } // its handle goes with it
                else if (args[i] == "--cleanup" && i + 2 < args.Length)
                {
                    int pid = int.Parse(args[i + 1]); string old = args[i + 2]; i += 2;
                    AppGuard.Cleanup(pid, old); // waits for the old instance to exit, so it no longer holds the single-instance mutex
                }
                else if (File.Exists(args[i])) files.Add(Path.GetFullPath(args[i]));
            }

            // Something outside the app holds a handle to this process with memory rights. Usually the program that started it
            // (CreateProcess hands over a full handle, before the shield): start again from here, so that handle points at a
            // process that has gone. If it's still there in the new one, the watchdog in MainForm pauses PIN entry.
            if (approve == null && relaunch == null && !fresh && Watchdog.CheckSelf() != null)
            {
                try { Process.Start(new ProcessStartInfo(AppGuard.ExePath, "--fresh " + Process.GetCurrentProcess().Id + " " + string.Join(" ", files.Select(f => "\"" + f + "\""))) { UseShellExecute = false }); return 0; } catch { }
            }

            // Whoever starts --approve holds a full handle to it (Explorer's add-in, or any program pretending to be it), so this
            // process never asks for the PIN itself: a fresh copy does, which nobody else holds a handle to (this one closes its
            // own at once), and its answer is passed back.
            if (approve != null && !approveRun) return ApproveInFreshCopy(approve);
            if (approveRun)
            {
                string holder = null; // our parent closes its handle within moments; anyone else still holding one gets no PIN prompt
                for (int t = 0; t < 30 && (holder = Watchdog.CheckSelf()) != null; t++) Thread.Sleep(100);
                if (holder != null)
                {
                    MessageBox.Show(holder + " has access to LocalNote's memory, so LocalNote won't ask for your PIN. If you don't know this program, it may be malware: scan the PC.", "LocalNote - another program is watching", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
            }

            if (!PrepareWebView()) return 2;

            if (approve != null)
            {
                // Started by the Explorer add-in: ask "are you sure?" and for the PIN. Exit code 0 lets Explorer go ahead.
                var form = new MainForm(AppGuard.Launch.Normal, approve, null);
                Application.Run(form);
                return form.ExitCode;
            }

            bool first;
            using (var mutex = new Mutex(true, MutexName, out first))
            {
                if (!first) { Forward(files); return 0; }
                if (!AppGuard.EnsureOwnFolder()) return 0;
                Directory.CreateDirectory(AppGuard.DataDir);
                var launch = AppGuard.Check();
                if (launch == AppGuard.Launch.Moved && !File.Exists(Path.Combine(AppGuard.DataDir, "vault.bin"))) { AppGuard.AcceptNewLocation(); launch = AppGuard.Launch.Normal; }
                if (launch == AppGuard.Launch.Normal) AppGuard.ProtectApp(AppGuard.AppDir, AppGuard.ExePath);
                AppGuard.RegisterCopyHook();
                AppGuard.ExcludeFromCrashReports();
                var form = new MainForm(launch, null, launch == AppGuard.Launch.Copy ? null : files);
                if (relaunch != null) form.Restore(relaunch[0], relaunch[1], relaunch[2] == "1");
                form.Alert = intruder;
                var quit = new EventWaitHandle(false, EventResetMode.AutoReset, QuitEvent);
                new Thread(() => { quit.WaitOne(); try { form.BeginInvoke((Action)(() => form.Close())); } catch { } }) { IsBackground = true }.Start();
                Application.Run(form);
                mutex.ReleaseMutex();
                return 0;
            }
        }

        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int code);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        static int ApproveInFreshCopy(string[] a)
        {
            Func<string, string> q = s => "\"" + (s.EndsWith("\\") ? s + "\\" : s) + "\"";
            IntPtr h;
            try
            {
                using (var p = Process.Start(new ProcessStartInfo(AppGuard.ExePath, "--approve-run " + q(a[0]) + " " + q(a[1]) + " " + q(a[2])) { UseShellExecute = false }))
                    h = OpenProcess(0x100000 | 0x1000 /* SYNCHRONIZE | QUERY_LIMITED: wait and read the exit code, nothing more */, false, p.Id);
            } // disposing p closes the full handle CreateProcess gave us
            catch { return 1; }
            if (h == IntPtr.Zero) return 1;
            try { WaitForSingleObject(h, 0xFFFFFFFF); int code; return GetExitCodeProcess(h, out code) ? code : 1; }
            finally { CloseHandle(h); }
        }

        /// <summary>Puts the right WebView2Loader.dll next to the data (it can't be loaded from inside the exe).</summary>
        static bool PrepareWebView()
        {
            try
            {
                string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : Environment.Is64BitProcess ? "x64" : "x86";
                string dir = Path.Combine(AppGuard.BinDir, arch);
                Directory.CreateDirectory(dir);
                string dll = Path.Combine(dir, "WebView2Loader.dll");
                byte[] want = AppGuard.Resource("WebView2Loader." + arch + ".dll");
                if (!File.Exists(dll) || !File.ReadAllBytes(dll).SequenceEqual(want)) File.WriteAllBytes(dll, want);
                SetLoader(dir);
                return true;
            }
            catch (Exception e)
            {
                MessageBox.Show("LocalNote needs Microsoft Edge WebView2, which comes with Windows 10 and 11 updates.\n\n" + e.Message, "LocalNote", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void SetLoader(string dir)
        {
            Microsoft.Web.WebView2.Core.CoreWebView2Environment.SetLoaderDllFolderPath(dir);
            Microsoft.Web.WebView2.Core.CoreWebView2Environment.GetAvailableBrowserVersionString(); // throws if the runtime is missing
        }

        /// <summary>Hands files to the running window and brings it to the front.</summary>
        static void Forward(List<string> files)
        {
            IntPtr h = FindWindow(null, "LocalNote");
            if (h == IntPtr.Zero) return;
            string text = string.Join("\n", files);
            IntPtr p = Marshal.StringToHGlobalUni(text);
            try
            {
                var cds = new COPYDATASTRUCT { cbData = (text.Length + 1) * 2, lpData = p };
                SendMessage(h, 0x004A, IntPtr.Zero, ref cds);
            }
            finally { Marshal.FreeHGlobal(p); }
            SetForegroundWindow(h);
        }

        /// <summary>Asks the main window to save, lock and close, and waits until it has.</summary>
        public static void QuitMainInstance()
        {
            try
            {
                EventWaitHandle ev;
                if (!EventWaitHandle.TryOpenExisting(QuitEvent, out ev)) return; // no main window running
                using (ev) ev.Set();
                using (var m = new Mutex(false, MutexName))
                {
                    try { if (m.WaitOne(8000)) m.ReleaseMutex(); }
                    catch (AbandonedMutexException) { }
                }
                Thread.Sleep(500);
            }
            catch { }
        }
    }
}

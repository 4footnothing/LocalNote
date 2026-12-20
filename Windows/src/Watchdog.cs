using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace LocalNote
{
    /// <summary>
    /// Watches who holds handles to the app's processes. The process shield (AppGuard.ShieldProcess) stops programs
    /// running as you from opening them, but not an administrator (SeDebugPrivilege skips permissions), and not a
    /// program that started LocalNote itself (CreateProcess hands it a full handle before the shield is up). Both
    /// show up in Windows' handle table, which any program can list. A holder with memory or code rights that is
    /// a desktop program (not the kernel, a system service or the app's own processes) is an intruder.
    /// It's a tripwire, not a wall: a driver, a SYSTEM service, or a quick open-read-close between checks isn't seen.
    /// </summary>
    static class Watchdog
    {
        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
        [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr h, int cls, byte[] buf, int len, out int ret);
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder s, ref int n);

        const int QUERY_LIMITED = 0x1000, SYNCHRONIZE = 0x100000;
        // create thread, VM operation/read/write, duplicate handle, set information, write DAC, write owner
        const uint DANGEROUS = 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x200 | 0x40000 | 0x80000;
        static readonly int Me = Process.GetCurrentProcess().Id;
        static IntPtr buf = IntPtr.Zero; static int bufLen;

        /// <summary>The first intruder seen ("name.exe (pid)"), or null. Set by the background check.</summary>
        public static volatile string Intruder;
        /// <summary>Raised on the watchdog thread when an intruder appears.</summary>
        public static event Action<string> Found;

        /// <summary>One check of the given processes: the first intruder, or null (also when Windows hides the table's object addresses).</summary>
        public static string Check(ICollection<int> tree, Dictionary<int, IntPtr> handles)
        {
            int ret, st;
            if (buf == IntPtr.Zero) { bufLen = 8 << 20; buf = Marshal.AllocHGlobal(bufLen); }
            while ((st = NtQuerySystemInformation(0x40 /* SystemExtendedHandleInformation */, buf, bufLen, out ret)) == unchecked((int)0xC0000004))
            {
                Marshal.FreeHGlobal(buf); bufLen = Math.Max(bufLen * 2, ret + (1 << 20)); buf = Marshal.AllocHGlobal(bufLen);
            }
            if (st != 0) return null;
            long count = (long)Marshal.ReadIntPtr(buf);
            int size = IntPtr.Size * 3 + 16, first = IntPtr.Size * 2;
            var ours = new Dictionary<IntPtr, int>(); var mine = new Dictionary<IntPtr, int>();
            foreach (var kv in handles) mine[kv.Value] = kv.Key;
            for (long i = 0; i < count; i++) // the kernel objects behind our own handles = the processes to watch
            {
                IntPtr e = buf + first + (int)(i * size);
                int pid; IntPtr obj = Marshal.ReadIntPtr(e);
                if ((long)Marshal.ReadIntPtr(e, IntPtr.Size) == Me && mine.TryGetValue(Marshal.ReadIntPtr(e, IntPtr.Size * 2), out pid) && obj != IntPtr.Zero) ours[obj] = pid;
            }
            // shortcut: Windows 11 24H2+ hides object addresses from non-admin programs, so the check sees nothing there; matching by DuplicateHandle would be the upgrade.
            if (ours.Count == 0) return null;
            for (long i = 0; i < count; i++)
            {
                IntPtr e = buf + first + (int)(i * size);
                if (!ours.ContainsKey(Marshal.ReadIntPtr(e)) || ((uint)Marshal.ReadInt32(e, IntPtr.Size * 3) & DANGEROUS) == 0) continue;
                int holder = (int)(long)Marshal.ReadIntPtr(e, IntPtr.Size);
                if (holder == 4 || tree.Contains(holder)) continue; // the kernel, the app itself
                string name = Name(holder);
                if (name != null) return name + " (" + holder + ")";
            }
            return null;
        }

        // A program on your desktop (yours, or elevated) can be opened this far; system services, antivirus and other users' programs can't.
        static string Name(int pid)
        {
            IntPtr h = OpenProcess(QUERY_LIMITED, false, pid);
            if (h == IntPtr.Zero) return null;
            try { var s = new StringBuilder(1024); int n = s.Capacity; return QueryFullProcessImageName(h, 0, s, ref n) ? System.IO.Path.GetFileName(s.ToString()) : "pid"; }
            finally { CloseHandle(h); }
        }

        /// <summary>Checks this process alone, right at start (before any secret exists).</summary>
        public static string CheckSelf()
        {
            IntPtr h = OpenProcess(QUERY_LIMITED | SYNCHRONIZE, false, Me);
            if (h == IntPtr.Zero) return null;
            try { return Check(new[] { Me }, new Dictionary<int, IntPtr> { { Me, h } }); } catch { return null; } finally { CloseHandle(h); }
        }

        /// <summary>
        /// Checks the app and its WebView2 processes in the background. Every 100 ms it reads how many handles point at
        /// each of them (cheap); when that changes, or every 5 s regardless, it reads the whole table (about 10 ms).
        /// </summary>
        public static void Start()
        {
            new Thread(() =>
            {
                var handles = new Dictionary<int, IntPtr>(); var info = new byte[56];
                long lastSum = -1; int ticks = 0;
                while (true)
                {
                    Thread.Sleep(100);
                    try
                    {
                        long sum = 0; int ret;
                        foreach (IntPtr h in handles.Values) if (NtQueryObject(h, 0 /* ObjectBasicInformation */, info, info.Length, out ret) == 0) sum += BitConverter.ToUInt32(info, 8);
                        if (sum == lastSum && ++ticks < 50) continue;
                        ticks = 0;
                        var tree = new HashSet<int>(AppGuard.Descendants("msedgewebview2.exe")) { Me };
                        foreach (int pid in new List<int>(handles.Keys)) if (!tree.Contains(pid)) { CloseHandle(handles[pid]); handles.Remove(pid); }
                        foreach (int pid in tree) if (!handles.ContainsKey(pid)) { IntPtr h = OpenProcess(QUERY_LIMITED | SYNCHRONIZE, false, pid); if (h != IntPtr.Zero) handles[pid] = h; }
                        string found = Check(tree, handles);
                        bool fresh = found != null && Intruder == null;
                        Intruder = found;
                        if (fresh && Found != null) Found(found);
                        sum = 0;
                        foreach (IntPtr h in handles.Values) if (NtQueryObject(h, 0, info, info.Length, out ret) == 0) sum += BitConverter.ToUInt32(info, 8);
                        lastSum = sum;
                    }
                    catch { }
                }
            }) { IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
        }
    }
}

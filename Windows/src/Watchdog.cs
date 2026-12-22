using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace LocalNote
{
    /// <summary>
    /// Watches who holds handles to the app's processes and threads. The shields (AppGuard.ShieldProcess/ShieldThread) stop
    /// programs running as you from opening them, but not an administrator (SeDebugPrivilege skips permissions), not a
    /// program that started LocalNote itself (CreateProcess hands it full process and thread handles before the shield is
    /// up), and not one that grabs a brand-new thread before it's shielded. All show up in Windows' handle table, which any
    /// program can list. A holder with memory or code rights that is a desktop program (not the kernel, a system service or
    /// the app's own processes) is an intruder.
    /// A quick open-use-close between checks leaves no handle, but code injected that way usually runs on a new thread that
    /// starts outside every loaded exe and DLL, so new threads are checked for that too (F42).
    /// It's a tripwire, not a wall: a driver, a SYSTEM service, a quick read, or an injected thread that ends within 100 ms isn't seen.
    /// </summary>
    static class Watchdog
    {
        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
        [DllImport("ntdll.dll")] static extern int NtQueryObject(IntPtr h, int cls, byte[] buf, int len, out int ret);
        [DllImport("ntdll.dll")] static extern int NtGetNextThread(IntPtr process, IntPtr thread, int access, int attributes, int flags, out IntPtr next);
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern int GetThreadId(IntPtr thread);
        [DllImport("kernel32.dll")] static extern IntPtr OpenThread(int access, bool inherit, int tid);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr thread, int cls, out IntPtr value, int len, IntPtr ret);
        [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address, byte[] info, IntPtr len);
        [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder s, ref int n);

        const int QUERY_LIMITED = 0x1000, SYNCHRONIZE = 0x100000, THREAD_QUERY_LIMITED = 0x800;
        // create thread, VM operation/read/write, duplicate handle, set information, write DAC, write owner
        const uint DANGEROUS = 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x200 | 0x40000 | 0x80000;
        // suspend, get/set registers, set information, set token, impersonate, write DAC, write owner: enough to run code without memory rights
        const uint THREAD_DANGEROUS = 0x2 | 0x8 | 0x10 | 0x20 | 0x80 | 0x100 | 0x200 | 0x40000 | 0x80000;
        static readonly int Me = Process.GetCurrentProcess().Id;
        static readonly IntPtr Self = (IntPtr)(-1); // GetCurrentProcess()
        static IntPtr buf = IntPtr.Zero; static int bufLen;

        /// <summary>Threads of the app's processes: thread id → our own wait + query handle (used to find them in the handle table).</summary>
        static readonly Dictionary<int, IntPtr> threads = new Dictionary<int, IntPtr>();

        /// <summary>Set for good once a thread running injected code is seen: this process can't be trusted again, only a new one.</summary>
        static bool injected;

        /// <summary>The first intruder seen ("name.exe (pid)"), or null. Set by the background check.</summary>
        public static volatile string Intruder;
        /// <summary>Raised on the watchdog thread when an intruder appears.</summary>
        public static event Action<string> Found;

        /// <summary>One check: the first intruder holding one of the given processes or threads, or null (also when Windows hides the table's object addresses).</summary>
        public static string Check(ICollection<int> tree, Dictionary<int, IntPtr> handles, ICollection<IntPtr> threadHandles)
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
            var mine = new Dictionary<IntPtr, uint>(); var ours = new Dictionary<IntPtr, uint>();
            foreach (var h in handles.Values) mine[h] = DANGEROUS;
            foreach (var h in threadHandles) mine[h] = THREAD_DANGEROUS;
            for (long i = 0; i < count; i++) // the kernel objects behind our own handles = the processes and threads to watch
            {
                IntPtr e = buf + first + (int)(i * size);
                uint mask; IntPtr obj = Marshal.ReadIntPtr(e);
                if ((long)Marshal.ReadIntPtr(e, IntPtr.Size) == Me && mine.TryGetValue(Marshal.ReadIntPtr(e, IntPtr.Size * 2), out mask) && obj != IntPtr.Zero) ours[obj] = mask;
            }
            // shortcut: Windows 11 24H2+ hides object addresses from non-admin programs, so the check sees nothing there; matching by DuplicateHandle would be the upgrade.
            if (ours.Count == 0) return null;
            for (long i = 0; i < count; i++)
            {
                IntPtr e = buf + first + (int)(i * size);
                uint mask;
                if (!ours.TryGetValue(Marshal.ReadIntPtr(e), out mask) || ((uint)Marshal.ReadInt32(e, IntPtr.Size * 3) & mask) == 0) continue;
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

        /// <summary>
        /// Did this thread start outside every loaded exe and DLL? Threads of Windows, .NET and WebView2 all start inside one;
        /// raw injected code doesn't (and the app refuses unsigned DLLs). False if the thread is already gone.
        /// </summary>
        public static bool StartsOutsideModules(IntPtr process, int tid)
        {
            IntPtr t = OpenThread(0x40 /* THREAD_QUERY_INFORMATION */, false, tid), start;
            if (t == IntPtr.Zero) return false;
            try
            {
                if (NtQueryInformationThread(t, 9 /* ThreadQuerySetWin32StartAddress */, out start, IntPtr.Size, IntPtr.Zero) != 0 || start == IntPtr.Zero) return false;
                var info = new byte[48]; // MEMORY_BASIC_INFORMATION
                if (VirtualQueryEx(process, start, info, (IntPtr)info.Length) == IntPtr.Zero) return false;
                return BitConverter.ToInt32(info, IntPtr.Size == 8 ? 40 : 24) != 0x1000000; // Type: MEM_IMAGE
            }
            finally { CloseHandle(t); }
        }

        /// <summary>
        /// Shields every not-yet-shielded thread of the given processes and keeps a wait handle to each; forgets threads that
        /// have ended. True if any thread was new. Callers hold the lock on threads.
        /// </summary>
        static bool ShieldThreads(IEnumerable<IntPtr> processes)
        {
            bool added = false;
            var seen = new HashSet<int>();
            foreach (IntPtr p in processes)
            {
                IntPtr cur = IntPtr.Zero, next; bool keep = true;
                while (NtGetNextThread(p, cur, SYNCHRONIZE | THREAD_QUERY_LIMITED, 0, 0, out next) == 0)
                {
                    if (cur != IntPtr.Zero && !keep) CloseHandle(cur); // closed only now: it was the cursor for the call above
                    int tid = GetThreadId(next);
                    keep = tid != 0 && !threads.ContainsKey(tid);
                    if (tid != 0) seen.Add(tid);
                    if (keep) { if (StartsOutsideModules(p, tid)) injected = true; AppGuard.ShieldThread(tid); threads[tid] = next; added = true; }
                    cur = next;
                }
                if (cur != IntPtr.Zero && !keep) CloseHandle(cur);
            }
            foreach (int tid in new List<int>(threads.Keys)) if (!seen.Contains(tid)) { CloseHandle(threads[tid]); threads.Remove(tid); }
            return added;
        }

        /// <summary>Shields this process's threads; called first thing in Main, right after the process shield.</summary>
        public static void ShieldOwnThreads() { lock (threads) ShieldThreads(new[] { Self }); }

        static IEnumerable<IntPtr> Watched()
        {
            yield return Self;
            foreach (var kv in AppGuard.Kept)
            {
                if (WaitForSingleObject(kv.Value, 0) == 0) { IntPtr gone; if (AppGuard.Kept.TryRemove(kv.Key, out gone)) CloseHandle(gone); continue; } // exited
                yield return kv.Value;
            }
        }

        /// <summary>Checks this process alone, right at start (before any secret exists): its process and its threads.</summary>
        public static string CheckSelf()
        {
            IntPtr h = OpenProcess(QUERY_LIMITED | SYNCHRONIZE, false, Me);
            if (h == IntPtr.Zero) return null;
            try { lock (threads) { ShieldThreads(new[] { Self }); return Check(new[] { Me }, new Dictionary<int, IntPtr> { { Me, h } }, threads.Values); } }
            catch { return null; }
            finally { CloseHandle(h); }
        }

        /// <summary>
        /// Checks the app and its WebView2 processes in the background. Every 100 ms it shields any new thread and reads how many
        /// handles point at each process and thread (cheap); when a thread is new, a count changes, or every 5 s regardless, it
        /// reads the whole handle table (about 10 ms).
        /// </summary>
        public static void Start()
        {
            new Thread(() =>
            {
                var handles = new Dictionary<int, IntPtr>(); var info = new byte[56];
                long lastSum = -1; int ticks = 0;
                Func<long> countHandles = () =>
                {
                    long s = 0; int r;
                    foreach (IntPtr h in handles.Values) if (NtQueryObject(h, 0 /* ObjectBasicInformation */, info, info.Length, out r) == 0) s += BitConverter.ToUInt32(info, 8);
                    foreach (IntPtr h in threads.Values) if (NtQueryObject(h, 0, info, info.Length, out r) == 0) s += BitConverter.ToUInt32(info, 8);
                    return s;
                };
                while (true)
                {
                    Thread.Sleep(100);
                    try
                    {
                        lock (threads)
                        {
                            bool added = ShieldThreads(Watched());
                            long sum = countHandles();
                            if (!added && sum == lastSum && ++ticks < 50) continue;
                            ticks = 0;
                            var tree = new HashSet<int>(AppGuard.Descendants("msedgewebview2.exe")) { Me };
                            foreach (int pid in new List<int>(handles.Keys)) if (!tree.Contains(pid)) { CloseHandle(handles[pid]); handles.Remove(pid); }
                            foreach (int pid in tree) if (!handles.ContainsKey(pid)) { IntPtr h = OpenProcess(QUERY_LIMITED | SYNCHRONIZE, false, pid); if (h != IntPtr.Zero) handles[pid] = h; }
                            string found = Check(tree, handles, threads.Values) ?? (injected ? "Code injected by an unknown program" : null);
                            bool fresh = found != null && Intruder == null;
                            Intruder = found;
                            if (fresh && Found != null) Found(found);
                            lastSum = countHandles();
                        }
                    }
                    catch { }
                }
            }) { IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
        }
    }
}

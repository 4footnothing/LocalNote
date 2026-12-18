using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace LocalNote
{
    /// <summary>
    /// Keystroke shield. While the app window is in front, a low-level keyboard hook takes every key that
    /// would type a character, stops it there (so it never reaches the rest of Windows' input system, other
    /// keyboard hooks or key-state polling), and hands the character straight to the app instead.
    /// The hook is re-installed every couple of seconds so it stays first in line.
    /// Keys that type nothing (arrows, Backspace, Enter, shortcuts) pass through normally.
    /// </summary>
    sealed class SecureInput : IDisposable
    {
        const int WH_KEYBOARD_LL = 13, WH_MOUSE_LL = 14, WM_KEYDOWN = 0x100, WM_SYSKEYDOWN = 0x104, LLMHF_INJECTED = 0x01;
        const int LLKHF_INJECTED = 0x10, LLKHF_ALTDOWN = 0x20;
        const int VK_SHIFT = 0x10, VK_CONTROL = 0x11, VK_MENU = 0x12, VK_CAPITAL = 0x14, VK_LWIN = 0x5B, VK_RWIN = 0x5C;

        [StructLayout(LayoutKind.Sequential)]
        struct KBDLLHOOKSTRUCT { public int vkCode, scanCode, flags, time; public IntPtr extra; }
        delegate IntPtr HookProc(int code, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetWindowsHookEx(int id, HookProc proc, IntPtr mod, int thread);
        [DllImport("user32.dll")] static extern bool UnhookWindowsHookEx(IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int code, IntPtr w, IntPtr l);
        [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
        [DllImport("user32.dll")] static extern short GetKeyState(int vk);
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern IntPtr GetKeyboardLayout(int thread);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int ToUnicodeEx(int vk, int scan, byte[] state, StringBuilder buf, int bufLen, int flags, IntPtr hkl);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandle(string name);
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
        [StructLayout(LayoutKind.Sequential)] struct MSLLHOOKSTRUCT { public int x, y, mouseData, flags, time; public IntPtr extra; }
        static readonly int MyPid = Process.GetCurrentProcess().Id;

        readonly HookProc proc, mouseProc;
        readonly Func<IntPtr> window;
        readonly Action<string> deliver;
        readonly HashSet<int> swallowed = new HashSet<int>();
        IntPtr hook, mouseHook;
        int lastPhysical = Environment.TickCount;
        /// <summary>Test switch: also shield synthetic keystrokes (normally passed through, e.g. the on-screen keyboard).</summary>
        public bool ShieldInjected;

        /// <param name="window">the main window; keys are only taken while exactly this window is in front</param>
        /// <param name="deliver">receives each character, on the thread that called Install (must pump messages)</param>
        public SecureInput(Func<IntPtr> window, Action<string> deliver)
        {
            this.window = window; this.deliver = deliver; proc = Hook; mouseProc = MouseHook;
        }

        public bool Installed { get { return hook != IntPtr.Zero; } }

        /// <summary>(Re)installs the hook so it is the newest one, which Windows calls first.</summary>
        public void Install()
        {
            IntPtr fresh = SetWindowsHookEx(WH_KEYBOARD_LL, proc, GetModuleHandle(null), 0);
            if (fresh != IntPtr.Zero) { if (hook != IntPtr.Zero) UnhookWindowsHookEx(hook); hook = fresh; } // keep the old one rather than none
            if (mouseHook == IntPtr.Zero) mouseHook = SetWindowsHookEx(WH_MOUSE_LL, mouseProc, GetModuleHandle(null), 0); // only watches, so it needn't be first
        }

        public void Dispose() { if (hook != IntPtr.Zero) UnhookWindowsHookEx(hook); if (mouseHook != IntPtr.Zero) UnhookWindowsHookEx(mouseHook); hook = mouseHook = IntPtr.Zero; }

        /// <summary>
        /// Milliseconds since the last physical key or mouse input made while LocalNote (or one of its dialogs) was in front.
        /// Injected input (SendInput) is flagged by Windows and messages posted to the window never reach these hooks, so a
        /// program driving the app can't reset it: it gates the idle lock, copying and exporting. Null if the hooks are missing.
        /// </summary>
        public long? PhysicalIdleMs { get { return hook == IntPtr.Zero || mouseHook == IntPtr.Zero ? (long?)null : (uint)(Environment.TickCount - lastPhysical); } }

        [DllImport("user32.dll")] static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] d, int n, int size);
        [StructLayout(LayoutKind.Sequential)] struct RAWINPUTDEVICE { public ushort page, usage; public int flags; public IntPtr target; }

        /// <summary>
        /// Touch screens and pens count as physical input too (Chromium takes them as pointer input, which the mouse hook never
        /// sees). Raw input reports only real digitizers: touch injected by a program (InjectTouchInput) doesn't come this way.
        /// The window then gets WM_INPUT, also in the background (INPUTSINK), and passes it to RawInput.
        /// </summary>
        public void WatchTouch(IntPtr hwnd)
        {
            var d = new[] { new RAWINPUTDEVICE { page = 0x0D, usage = 0x04 /* touch screen */, flags = 0x100, target = hwnd }, new RAWINPUTDEVICE { page = 0x0D, usage = 0x02 /* pen */, flags = 0x100, target = hwnd } };
            RegisterRawInputDevices(d, d.Length, Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
        }

        public void RawInput() { if (OursInFront()) lastPhysical = Environment.TickCount; }

        static bool OursInFront() { int pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid); return pid == MyPid; }

        IntPtr MouseHook(int code, IntPtr wParam, IntPtr lParam)
        {
            try { if (code >= 0 && (((MSLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(MSLLHOOKSTRUCT))).flags & LLMHF_INJECTED) == 0 && OursInFront()) lastPhysical = Environment.TickCount; }
            catch { }
            return CallNextHookEx(mouseHook, code, wParam, lParam);
        }

        static bool Down(int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; }

        IntPtr Hook(int code, IntPtr wParam, IntPtr lParam)
        {
            try
            {
                if (code >= 0) { var k = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT)); if ((k.flags & LLKHF_INJECTED) == 0 && OursInFront()) lastPhysical = Environment.TickCount; }
                if (code >= 0) { if (Handle((int)wParam, (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT)))) return (IntPtr)1; }
            }
            catch { /* never break the keyboard */ }
            return CallNextHookEx(hook, code, wParam, lParam);
        }

        bool Handle(int msg, KBDLLHOOKSTRUCT k)
        {
            bool down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            if (!down) return swallowed.Remove(k.vkCode); // swallow the key-up of a key we took
            if (GetForegroundWindow() != window()) return false;
            if ((k.flags & LLKHF_INJECTED) != 0 && !ShieldInjected) return false;
            bool ctrl = Down(VK_CONTROL), alt = (k.flags & LLKHF_ALTDOWN) != 0 || Down(VK_MENU);
            if (Down(VK_LWIN) || Down(VK_RWIN)) return false;
            if (ctrl != alt) return false; // Ctrl+… and Alt+… are shortcuts; Ctrl+Alt is AltGr
            IntPtr hkl = GetKeyboardLayout(0);
            int lang = (int)((long)hkl & 0x3FF);
            // shortcut: CJK input methods compose text in their own window, so their keys pass through unshielded; a TSF-aware shield would cover them.
            if (lang == 0x04 || lang == 0x11 || lang == 0x12) return false;
            var state = new byte[256];
            if (Down(VK_SHIFT)) state[VK_SHIFT] = 0x80;
            if (ctrl && alt) { state[VK_CONTROL] = 0x80; state[VK_MENU] = 0x80; }
            if ((GetKeyState(VK_CAPITAL) & 1) != 0) state[VK_CAPITAL] = 0x01;
            var buf = new StringBuilder(8);
            int n = ToUnicodeEx(k.vkCode, k.scanCode, state, buf, buf.Capacity, 0x4 /* don't change keyboard state */, hkl);
            if (n <= 0) return false; // dead key or no character
            string s = buf.ToString(0, n);
            foreach (char c in s) if (c < 0x20 || c == 0x7F) return false; // Enter, Tab, Backspace, Esc…
            swallowed.Add(k.vkCode);
            deliver(s);
            return true;
        }
    }
}

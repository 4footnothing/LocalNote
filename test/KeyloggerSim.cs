// Keylogger simulation: proves what common user-mode keyloggers see while Private Notes has focus.
//   KeyloggerSim.exe logger <seconds>   - a fake keylogger using three capture methods at once
//   KeyloggerSim.exe app <text>         - a window with the app's keystroke shield that types <text> into itself
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using PrivateNotes;

static class KeyloggerSim
{
    [DllImport("user32.dll")] static extern IntPtr SetWindowsHookEx(int id, LL proc, IntPtr mod, int thread);
    [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int code, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] d, int n, int size);
    [DllImport("user32.dll")] static extern int GetRawInputData(IntPtr h, int cmd, byte[] data, ref int size, int hdr);
    [DllImport("user32.dll")] static extern int SendInput(int n, INPUT[] inputs, int size);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern short VkKeyScan(char c);
    [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, IntPtr pid);
    [DllImport("user32.dll")] static extern bool AttachThreadInput(int a, int b, bool attach);
    [DllImport("kernel32.dll")] static extern int GetCurrentThreadId();
    [DllImport("kernel32.dll")] static extern IntPtr GetModuleHandle(string n);
    delegate IntPtr LL(int code, IntPtr w, IntPtr l);
    [StructLayout(LayoutKind.Sequential)] struct RAWINPUTDEVICE { public ushort page, usage; public int flags; public IntPtr target; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort vk, scan; public int flags, time; public IntPtr extra; }
    [StructLayout(LayoutKind.Explicit, Size = 40)] struct INPUT { [FieldOffset(0)] public int type; [FieldOffset(8)] public KEYBDINPUT ki; }

    static readonly StringBuilder hookSaw = new StringBuilder(), rawSaw = new StringBuilder(), pollSaw = new StringBuilder();
    static LL keep;

    [STAThread]
    static int Main(string[] a) { return a[0] == "logger" ? Logger(int.Parse(a[1])) : App(a[1], a[2] == "1", int.Parse(a[3])); }

    static char Name(int vk) { return (vk >= 0x30 && vk <= 0x39) || (vk >= 0x41 && vk <= 0x5A) ? (char)vk : '\0'; }

    class RawSink : Form
    {
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x00FF) // WM_INPUT
            {
                int size = 0; GetRawInputData(m.LParam, 0x10000003, null, ref size, 24);
                var buf = new byte[size]; GetRawInputData(m.LParam, 0x10000003, buf, ref size, 24);
                int hdr = IntPtr.Size == 8 ? 24 : 16;
                int flags = BitConverter.ToUInt16(buf, hdr + 2), vk = BitConverter.ToUInt16(buf, hdr + 6);
                if ((flags & 1) == 0) { char c = Name(vk); if (c != 0) rawSaw.Append(c); }
            }
            base.WndProc(ref m);
        }
    }

    static int Logger(int seconds)
    {
        keep = (code, w, l) => { if (code >= 0 && (int)w == 0x100) { char c = Name(Marshal.ReadInt32(l)); if (c != 0) hookSaw.Append(c); } return CallNextHookEx(IntPtr.Zero, code, w, l); };
        SetWindowsHookEx(13, keep, GetModuleHandle(null), 0);
        var sink = new RawSink { ShowInTaskbar = false, Opacity = 0 };
        sink.Load += (s, e) => RegisterRawInputDevices(new[] { new RAWINPUTDEVICE { page = 1, usage = 6, flags = 0x100 /* INPUTSINK */, target = sink.Handle } }, 1, Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
        var poll = new Thread(() =>
        {
            var was = new bool[256];
            var end = DateTime.Now.AddSeconds(seconds);
            while (DateTime.Now < end)
            {
                for (int vk = 0x30; vk <= 0x5A; vk++) { bool d = (GetAsyncKeyState(vk) & 0x8000) != 0; if (d && !was[vk] && Name(vk) != 0) lock (pollSaw) pollSaw.Append(Name(vk)); was[vk] = d; }
                Thread.Sleep(1);
            }
        }) { IsBackground = true };
        poll.Start();
        var t = new System.Windows.Forms.Timer { Interval = seconds * 1000 };
        t.Tick += (s, e) => sink.Close();
        t.Start();
        Application.Run(sink);
        Console.WriteLine("keylogger hook saw:   \"" + hookSaw + "\"");
        Console.WriteLine("keylogger raw input:  \"" + rawSaw + "\"");
        lock (pollSaw) Console.WriteLine("keylogger key-poll:   \"" + pollSaw + "\"");
        return 0;
    }

    static int App(string text, bool useShield, int delay)
    {
        var f = new Form { Text = "shield test", Width = 300, Height = 120, TopMost = true };
        var got = new StringBuilder(); var box = new TextBox { Dock = DockStyle.Fill }; f.Controls.Add(box);
        var shield = new SecureInput(() => f.Handle, s => got.Append(s)) { ShieldInjected = true };
        f.Shown += (s, e) =>
        {
            if (useShield) { shield.Install(); var re = new System.Windows.Forms.Timer { Interval = 500 }; re.Tick += (s9, e9) => shield.Install(); re.Start(); }
            int fg = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero), me = GetCurrentThreadId();
            AttachThreadInput(me, fg, true); SetForegroundWindow(f.Handle); f.Activate(); AttachThreadInput(me, fg, false);
            var t = new System.Windows.Forms.Timer { Interval = delay };
            t.Tick += (s2, e2) =>
            {
                t.Stop();
                bool front = GetForegroundWindow() == f.Handle;
                Console.WriteLine("app in front: " + front);
                if (!front) { f.Close(); return; } // never type into someone else's window
                var list = new List<INPUT>();
                foreach (char c in text)
                {
                    ushort vk = (ushort)(VkKeyScan(c) & 0xFF);
                    list.Add(new INPUT { type = 1, ki = new KEYBDINPUT { vk = vk } });
                    list.Add(new INPUT { type = 1, ki = new KEYBDINPUT { vk = vk, flags = 2 } });
                }
                SendInput(list.Count, list.ToArray(), Marshal.SizeOf(typeof(INPUT)));
                var done = new System.Windows.Forms.Timer { Interval = 800 };
                done.Tick += (s3, e3) => { done.Stop(); f.Close(); };
                done.Start();
            };
            t.Start();
        };
        Application.Run(f);
        shield.Dispose();
        Console.WriteLine("app received:         \"" + got + box.Text + "\"");
        return 0;
    }
}



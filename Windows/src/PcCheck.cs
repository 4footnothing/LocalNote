using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using Microsoft.Win32;

namespace LocalNote
{
    /// <summary>
    /// What Windows does with memory and the disk outside the app, read without admin rights, for Settings: while
    /// unlocked, note text can land in the page file or the hibernation file, and only drive encryption covers those.
    /// </summary>
    static class PcCheck
    {
        public static Dictionary<string, object> Status()
        {
            string sys = Path.GetPathRoot(Environment.SystemDirectory);
            return new Dictionary<string, object>
            {
                { "bitlocker", BitLocker(sys) },
                { "hiberfil", Exists(Path.Combine(sys, "hiberfil.sys")) },
                { "pagefileEncrypted", RegInt(@"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsEncryptPagingFile") == 1 },
                { "account", Account() },
                { "uac", Uac() },
                { "secureBoot", SecureBoot() }
            };
        }

        [System.Runtime.InteropServices.DllImport("advapi32.dll")] static extern bool GetTokenInformation(IntPtr token, int cls, out int value, int len, out int ret);

        /// <summary>"standard", "admin" (an administrator account, running unelevated as usual) or "elevated" (running as administrator now).</summary>
        static string Account()
        {
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    int type, ret;
                    if (GetTokenInformation(id.Token, 18 /* TokenElevationType */, out type, 4, out ret))
                    {
                        if (type == 2) return "elevated";
                        if (type == 3) return "admin"; // a filtered token: this account can elevate
                    }
                    // TokenElevationTypeDefault: a standard user, or an administrator with UAC off
                    return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) ? "admin" : "standard";
                }
            }
            catch { return "unknown"; }
        }

        /// <summary>"always" (Always notify), "default", "never" (elevates without asking), "off" (UAC disabled) or "custom".</summary>
        static string Uac()
        {
            const string k = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            if (RegInt(k, "EnableLUA", 1) == 0) return "off";
            int c = RegInt(k, "ConsentPromptBehaviorAdmin", 5);
            return c == 2 ? "always" : c == 5 ? "default" : c == 0 ? "never" : "custom";
        }

        static string SecureBoot()
        {
            int v = RegInt(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", -1);
            return v == 1 ? "on" : v == 0 ? "off" : "unknown";
        }

        static bool Exists(string f) { try { return File.Exists(f); } catch { return false; } }

        static int RegInt(string key, string name, int def = 0)
        {
            try { using (var k = Registry.LocalMachine.OpenSubKey(key)) return Convert.ToInt32(k == null ? def : k.GetValue(name, def)); } catch { return def; }
        }

        /// <summary>"on", "off", "suspended" or "unknown", from the shell's System.Volume.BitLockerProtection (no admin needed).</summary>
        static string BitLocker(string drive)
        {
            object v = null;
            var t = new Thread(() =>
            {
                try
                {
                    var shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
                    dynamic ns = shell.GetType().InvokeMember("NameSpace", System.Reflection.BindingFlags.InvokeMethod, null, shell, new object[] { drive });
                    v = ns.Self.ExtendedProperty("System.Volume.BitLockerProtection");
                }
                catch { }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.IsBackground = true;
            t.Start();
            if (!t.Join(3000)) return "unknown";
            return Describe(v);
        }

        // 1 on, 3 encrypting, 6 on (locked); 2 off, 4 decrypting, 8 waiting for activation; 5 suspended (key kept in the clear)
        internal static string Describe(object v)
        {
            int n; try { n = Convert.ToInt32(v); } catch { return "unknown"; }
            switch (n) { case 1: case 3: case 6: return "on"; case 2: case 4: case 8: return "off"; case 5: return "suspended"; default: return "unknown"; }
        }
    }
}

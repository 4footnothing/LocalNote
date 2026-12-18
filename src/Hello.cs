using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace LocalNote
{
    /// <summary>A key that only a person can release. Faked in the tests.</summary>
    interface ISecondFactor
    {
        bool Available { get; }
        /// <summary>Creates a key (asks the person to confirm) and returns its name.</summary>
        string Create();
        /// <summary>Encrypts to the key's public half: no prompt.</summary>
        byte[] Encrypt(string name, byte[] data);
        /// <summary>Asks the person to confirm, then decrypts. Throws Hello.HelloException.</summary>
        byte[] Decrypt(string name, byte[] data);
        void Delete(string name);
    }

    /// <summary>
    /// Windows Hello keys (Microsoft Passport key storage provider). Using the private half shows Windows' own
    /// "Making sure it's you" prompt (Windows Hello PIN, face or fingerprint), every time: the key is created
    /// with "authentication mandatory", so Windows never reuses an earlier confirmation. The key lives in the
    /// TPM where there is one. Windows Hello must be set up (Settings > Accounts > Sign-in options).
    /// Any program running as you can ask for the same prompt; what it can't do is skip it.
    /// </summary>
    sealed class Hello : ISecondFactor
    {
        const string Provider = "Microsoft Passport Key Storage Provider";
        const int NCRYPT_PAD_PKCS1_FLAG = 2, NCRYPT_ALLOW_DECRYPT_FLAG = 1, AUTH_MANDATORY = 1;
        const int NTE_BAD_KEYSET = unchecked((int)0x80090016), NTE_USER_CANCELLED = unchecked((int)0x80090036), NTE_NO_KEY = unchecked((int)0x8009000D);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenStorageProvider(out IntPtr prov, string name, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptCreatePersistedKey(IntPtr prov, out IntPtr key, string alg, string name, int legacySpec, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenKey(IntPtr prov, out IntPtr key, string name, int legacySpec, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptSetProperty(IntPtr obj, string prop, byte[] value, int size, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptFinalizeKey(IntPtr key, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptEncrypt(IntPtr key, byte[] input, int inLen, IntPtr pad, byte[] output, int outLen, out int result, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptDecrypt(IntPtr key, byte[] input, int inLen, IntPtr pad, byte[] output, int outLen, out int result, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptDeleteKey(IntPtr key, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptFreeObject(IntPtr obj);
        [DllImport("cryptngc.dll", CharSet = CharSet.Unicode)] static extern int NgcGetDefaultDecryptionKeyName(string sid, int a, int b, out IntPtr name);

        /// <summary>The window Windows' prompt belongs to (set by MainForm).</summary>
        public static IntPtr Owner;

        public sealed class HelloException : Exception
        {
            public readonly int Code;
            public HelloException(string what, int code) : base(what + " failed: 0x" + code.ToString("X8")) { Code = code; }
            public bool Cancelled { get { return Code == NTE_USER_CANCELLED; } }
            /// <summary>The key is gone: Windows Hello was reset or removed (this deletes its keys).</summary>
            public bool Missing { get { return Code == NTE_BAD_KEYSET || Code == NTE_NO_KEY; } }
        }

        static void Check(int hr, string what) { if (hr != 0) throw new HelloException(what, hr); }
        static string Sid { get { return WindowsIdentity.GetCurrent().User.Value; } }

        static IntPtr OpenProvider() { IntPtr p; Check(NCryptOpenStorageProvider(out p, Provider, 0), "open Windows Hello provider"); return p; }

        /// <summary>Windows Hello is set up for this account (it has its own default key once it is).</summary>
        public bool Available
        {
            get
            {
                try
                {
                    NCryptFreeObject(OpenProvider());
                    IntPtr n; return NgcGetDefaultDecryptionKeyName(Sid, 0, 0, out n) == 0 && n != IntPtr.Zero && Marshal.PtrToStringUni(n).Length > 0;
                }
                catch { return false; }
            }
        }

        // Shown in Windows' prompt, and parented to the app's window so the prompt comes up in front of it.
        static void Prompt(IntPtr key, string why)
        {
            if (Owner != IntPtr.Zero) { var h = IntPtr.Size == 8 ? BitConverter.GetBytes(Owner.ToInt64()) : BitConverter.GetBytes(Owner.ToInt32()); NCryptSetProperty(key, "HWND Handle", h, h.Length, 0); }
            var w = Encoding.Unicode.GetBytes(why + "\0"); NCryptSetProperty(key, "Use Context", w, w.Length, 0);
        }

        public string Create()
        {
            string name = Sid + "//LocalNote/vault/" + Rand.Hex(Rand.Bytes(8));
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                Check(NCryptCreatePersistedKey(prov, out key, "RSA", name, 0, 0), "create Windows Hello key");
                Check(NCryptSetProperty(key, "Length", BitConverter.GetBytes(2048), 4, 0), "set key length");
                Check(NCryptSetProperty(key, "Key Usage", BitConverter.GetBytes(NCRYPT_ALLOW_DECRYPT_FLAG), 4, 0), "set key usage");
                var mandatory = BitConverter.GetBytes(AUTH_MANDATORY); // ask every time
                if (NCryptSetProperty(key, "NgcCacheType", mandatory, 4, 0) != 0) Check(NCryptSetProperty(key, "NgcCacheTypeProperty", mandatory, 4, 0), "set prompt policy");
                Prompt(key, "Turn on Windows Hello for LocalNote");
                Check(NCryptFinalizeKey(key, 0), "finalize Windows Hello key"); // the prompt
                return name;
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        static IntPtr Open(IntPtr prov, string name) { IntPtr key; Check(NCryptOpenKey(prov, out key, name, 0, 0), "open Windows Hello key"); return key; }

        public byte[] Encrypt(string name, byte[] data)
        {
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                key = Open(prov, name);
                var output = new byte[512]; int n;
                Check(NCryptEncrypt(key, data, data.Length, IntPtr.Zero, output, output.Length, out n, NCRYPT_PAD_PKCS1_FLAG), "Windows Hello encrypt");
                return Bytes.Slice(output, 0, n);
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        public byte[] Decrypt(string name, byte[] data)
        {
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                key = Open(prov, name);
                Prompt(key, "Unlock LocalNote");
                var output = new byte[512]; int n;
                Check(NCryptDecrypt(key, data, data.Length, IntPtr.Zero, output, output.Length, out n, NCRYPT_PAD_PKCS1_FLAG), "Windows Hello decrypt"); // the prompt
                return Bytes.Slice(output, 0, n);
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        public void Delete(string name)
        {
            IntPtr prov = OpenProvider(), key;
            try
            {
                int hr = NCryptOpenKey(prov, out key, name, 0, 0);
                if (hr == NTE_BAD_KEYSET || hr == NTE_NO_KEY) return;
                Check(hr, "open Windows Hello key");
                hr = NCryptDeleteKey(key, 0);
                if (hr != 0) { NCryptFreeObject(key); Check(hr, "delete Windows Hello key"); }
            }
            finally { NCryptFreeObject(prov); }
        }
    }
}

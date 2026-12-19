using System;
using System.Runtime.InteropServices;
using System.Text;

namespace LocalNote
{
    /// <summary>
    /// RSA-2048 keys that live inside this PC's TPM (Microsoft Platform Crypto Provider).
    /// The private half never leaves the chip. A key can require an authorisation value; the TPM itself
    /// counts wrong values and locks out after too many (dictionary-attack protection), so guesses
    /// can't be tried offline or quickly, even by an administrator.
    /// </summary>
    static class Tpm
    {
        const string Provider = "Microsoft Platform Crypto Provider";
        const int NCRYPT_SILENT_FLAG = 0x40, NCRYPT_OVERWRITE_KEY_FLAG = 0x80, NCRYPT_PAD_OAEP_FLAG = 4;
        const int NTE_BAD_KEYSET = unchecked((int)0x80090016);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct OaepInfo { public string pszAlgId; public IntPtr pbLabel; public int cbLabel; }

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenStorageProvider(out IntPtr prov, string name, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptCreatePersistedKey(IntPtr prov, out IntPtr key, string alg, string name, int legacySpec, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptOpenKey(IntPtr prov, out IntPtr key, string name, int legacySpec, int flags);
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptSetProperty(IntPtr obj, string prop, byte[] value, int size, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptFinalizeKey(IntPtr key, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptEncrypt(IntPtr key, byte[] input, int inLen, ref OaepInfo pad, byte[] output, int outLen, out int result, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptDecrypt(IntPtr key, byte[] input, int inLen, ref OaepInfo pad, byte[] output, int outLen, out int result, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptDeleteKey(IntPtr key, int flags);
        [DllImport("ncrypt.dll")] static extern int NCryptFreeObject(IntPtr obj);

        public class TpmException : Exception
        {
            public readonly int Code;
            public TpmException(string what, int code) : base(what + " failed: 0x" + code.ToString("X8")) { Code = code; }
            /// <summary>The authorisation value (derived from the PIN) was wrong.</summary>
            // The Platform Crypto Provider reports TPM_RC_AUTH_FAIL as NTE_PERM (checked on this machine).
            public bool AuthFailed { get { return Code == unchecked((int)0x80090010) || Code == unchecked((int)0x80290408) || Code == unchecked((int)0x8028008E) || Code == unchecked((int)0x8028098E) || Code == unchecked((int)0x8028099D); } }
            /// <summary>
            /// The TPM is refusing PIN-protected keys for a while after too many wrong values (anti-hammering).
            /// 0x80290409 TPM_E_PCP_AUTHENTICATION_IGNORED was seen on this machine after ~7 wrong values.
            /// </summary>
            public bool LockedOut { get { return Code == unchecked((int)0x80290409) || Code == unchecked((int)0x80280921) || Code == unchecked((int)0x80280803) || Code == unchecked((int)0x80280922); } }
            public bool Missing { get { return Code == NTE_BAD_KEYSET; } }
        }

        static void Check(int hr, string what) { if (hr != 0) throw new TpmException(what, hr); }

        static IntPtr OpenProvider()
        {
            IntPtr p; Check(NCryptOpenStorageProvider(out p, Provider, 0), "open TPM provider");
            return p;
        }

        /// <summary>Tests only: behave as a PC without a TPM.</summary>
        internal static bool SimulateMissing;

        public static bool Available()
        {
            if (SimulateMissing) return false;
            try { NCryptFreeObject(OpenProvider()); return true; } catch { return false; }
        }

        static byte[] Utf16z(string s) { return Encoding.Unicode.GetBytes(s + "\0"); }

        /// <summary>Creates a TPM key. auth may be null for a key that needs no authorisation.</summary>
        public static void Create(string name, string auth)
        {
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                Check(NCryptCreatePersistedKey(prov, out key, "RSA", name, 0, NCRYPT_OVERWRITE_KEY_FLAG), "create TPM key");
                Check(NCryptSetProperty(key, "Length", BitConverter.GetBytes(2048), 4, 0), "set key length");
                if (auth != null) { var a = Utf16z(auth); Check(NCryptSetProperty(key, "SmartCardPin", a, a.Length, NCRYPT_SILENT_FLAG), "set key authorisation"); }
                Check(NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG), "finalize TPM key");
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        static IntPtr Open(IntPtr prov, string name)
        {
            IntPtr key; Check(NCryptOpenKey(prov, out key, name, 0, NCRYPT_SILENT_FLAG), "open TPM key");
            return key;
        }

        public static byte[] Encrypt(string name, byte[] data)
        {
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                key = Open(prov, name);
                var pad = new OaepInfo { pszAlgId = "SHA256" };
                var output = new byte[256]; int n;
                Check(NCryptEncrypt(key, data, data.Length, ref pad, output, output.Length, out n, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG), "TPM encrypt");
                return Bytes.Slice(output, 0, n);
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        public static byte[] Decrypt(string name, string auth, byte[] data)
        {
            IntPtr prov = OpenProvider(), key = IntPtr.Zero;
            try
            {
                key = Open(prov, name);
                if (auth != null) { var a = Utf16z(auth); Check(NCryptSetProperty(key, "SmartCardPin", a, a.Length, NCRYPT_SILENT_FLAG), "set key authorisation"); }
                var pad = new OaepInfo { pszAlgId = "SHA256" };
                var output = new byte[256]; int n;
                Check(NCryptDecrypt(key, data, data.Length, ref pad, output, output.Length, out n, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG), "TPM decrypt");
                return Bytes.Slice(output, 0, n);
            }
            finally { if (key != IntPtr.Zero) NCryptFreeObject(key); NCryptFreeObject(prov); }
        }

        public static void Delete(string name)
        {
            IntPtr prov = OpenProvider(), key;
            try
            {
                int hr = NCryptOpenKey(prov, out key, name, 0, NCRYPT_SILENT_FLAG);
                if (hr == NTE_BAD_KEYSET) return;
                Check(hr, "open TPM key");
                hr = NCryptDeleteKey(key, 0); // frees the handle on success
                if (hr != 0) { NCryptFreeObject(key); Check(hr, "delete TPM key"); }
            }
            finally { NCryptFreeObject(prov); }
        }
    }
}

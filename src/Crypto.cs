using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace LocalNote
{
    /// <summary>AES-256-GCM through Windows CNG (BCrypt). Output = ciphertext || 16-byte tag, the same layout as Java's Cipher.doFinal.</summary>
    static unsafe class AesGcm
    {
        public class TagMismatch : CryptographicException { public TagMismatch() : base("authentication tag mismatch") { } }

        [StructLayout(LayoutKind.Sequential)]
        struct AuthInfo
        {
            public int cbSize, dwInfoVersion;
            public byte* pbNonce; public int cbNonce;
            public byte* pbAuthData; public int cbAuthData;
            public byte* pbTag; public int cbTag;
            public byte* pbMacContext; public int cbMacContext;
            public int cbAAD; public long cbData; public int dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] static extern int BCryptOpenAlgorithmProvider(out IntPtr alg, string id, string impl, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] static extern int BCryptSetProperty(IntPtr h, string prop, byte[] input, int size, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptGenerateSymmetricKey(IntPtr alg, out IntPtr key, IntPtr obj, int objLen, byte[] secret, int secretLen, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptDestroyKey(IntPtr key);
        [DllImport("bcrypt.dll")] static extern int BCryptEncrypt(IntPtr key, byte* input, int inLen, ref AuthInfo info, IntPtr iv, int ivLen, byte* output, int outLen, out int result, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptDecrypt(IntPtr key, byte* input, int inLen, ref AuthInfo info, IntPtr iv, int ivLen, byte* output, int outLen, out int result, int flags);

        static readonly IntPtr Alg = OpenAlg();
        static readonly byte[] Empty = new byte[1];

        static IntPtr OpenAlg()
        {
            IntPtr h;
            Check(BCryptOpenAlgorithmProvider(out h, "AES", null, 0));
            byte[] mode = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            Check(BCryptSetProperty(h, "ChainingMode", mode, mode.Length, 0));
            return h;
        }

        static void Check(int status) { if (status != 0) throw new CryptographicException("BCrypt error 0x" + status.ToString("X8")); }

        public static byte[] Encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plain, int off = 0, int len = -1)
        {
            if (len < 0) len = plain.Length - off;
            byte[] output = new byte[len + 16];
            IntPtr k; Check(BCryptGenerateSymmetricKey(Alg, out k, IntPtr.Zero, 0, key, key.Length, 0));
            try
            {
                aad = aad ?? new byte[0];
                fixed (byte* pIv = iv) fixed (byte* pAad = aad.Length == 0 ? Empty : aad) fixed (byte* pIn = plain.Length == 0 ? Empty : plain) fixed (byte* pOut = output)
                {
                    var info = Info(pIv, iv.Length, pAad, aad.Length, pOut + len);
                    int n; Check(BCryptEncrypt(k, pIn + off, len, ref info, IntPtr.Zero, 0, pOut, len, out n, 0));
                }
            }
            finally { BCryptDestroyKey(k); }
            return output;
        }

        /// <summary>Decrypts ciphertext||tag. Throws TagMismatch when the key, AAD or data are wrong.</summary>
        public static byte[] Decrypt(byte[] key, byte[] iv, byte[] aad, byte[] data, int off = 0, int len = -1)
        {
            if (len < 0) len = data.Length - off;
            if (len < 16) throw new TagMismatch();
            int ctLen = len - 16;
            byte[] output = new byte[ctLen];
            IntPtr k; Check(BCryptGenerateSymmetricKey(Alg, out k, IntPtr.Zero, 0, key, key.Length, 0));
            try
            {
                aad = aad ?? new byte[0];
                fixed (byte* pIv = iv) fixed (byte* pAad = aad.Length == 0 ? Empty : aad) fixed (byte* pIn = data) fixed (byte* pOut = ctLen == 0 ? Empty : output)
                {
                    var info = Info(pIv, iv.Length, pAad, aad.Length, pIn + off + ctLen);
                    int n; int st = BCryptDecrypt(k, pIn + off, ctLen, ref info, IntPtr.Zero, 0, pOut, ctLen, out n, 0);
                    if (st == unchecked((int)0xC000A002)) throw new TagMismatch();
                    Check(st);
                }
            }
            finally { BCryptDestroyKey(k); }
            return output;
        }

        static AuthInfo Info(byte* iv, int ivLen, byte* aad, int aadLen, byte* tag)
        {
            return new AuthInfo
            {
                cbSize = Marshal.SizeOf(typeof(AuthInfo)), dwInfoVersion = 1,
                pbNonce = iv, cbNonce = ivLen, pbAuthData = aadLen == 0 ? null : aad, cbAuthData = aadLen, pbTag = tag, cbTag = 16
            };
        }
    }

    static class Rand
    {
        static readonly RNGCryptoServiceProvider Rng = new RNGCryptoServiceProvider();
        public static byte[] Bytes(int n) { var b = new byte[n]; lock (Rng) Rng.GetBytes(b); return b; }
        public static string Hex(byte[] b) { var sb = new StringBuilder(b.Length * 2); foreach (var x in b) sb.Append(x.ToString("x2")); return sb.ToString(); }
    }

    /// <summary>
    /// The data key while unlocked. Kept encrypted with CryptProtectMemory (a key only this process can use, for this boot)
    /// in a page locked out of the page file, and opened into a pinned array only for each operation, then wiped. A memory
    /// dump, the page file or a quick read of the process sees ciphertext. Code running inside the process (an administrator
    /// can inject it) still gets the key.
    /// </summary>
    sealed class KeyBox : IDisposable
    {
        [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr size, int type, int protect);
        [DllImport("kernel32.dll")] static extern bool VirtualFree(IntPtr a, UIntPtr size, int type);
        [DllImport("kernel32.dll")] static extern bool VirtualLock(IntPtr a, UIntPtr size);
        [DllImport("kernel32.dll")] static extern bool VirtualUnlock(IntPtr a, UIntPtr size);
        [DllImport("crypt32.dll")] static extern bool CryptProtectMemory(IntPtr p, int n, int flags);
        [DllImport("crypt32.dll")] static extern bool CryptUnprotectMemory(IntPtr p, int n, int flags);
        const int N = 32, PAGE = 4096; // N: a multiple of CRYPTPROTECTMEMORY_BLOCK_SIZE (16)
        IntPtr p;

        public KeyBox(byte[] key)
        {
            if (key == null || key.Length != N) throw new ArgumentException("key");
            p = VirtualAlloc(IntPtr.Zero, (UIntPtr)PAGE, 0x3000 /* MEM_COMMIT | MEM_RESERVE */, 0x04 /* PAGE_READWRITE */);
            if (p == IntPtr.Zero) throw new OutOfMemoryException();
            VirtualLock(p, (UIntPtr)PAGE); // best effort: the working-set quota allows a few pages
            Marshal.Copy(key, 0, p, N);
            if (!CryptProtectMemory(p, N, 0 /* SAME_PROCESS */)) { Dispose(); throw new CryptographicException("CryptProtectMemory failed"); }
        }

        /// <summary>Runs f with the plain key in a pinned array that's wiped as soon as f returns.</summary>
        public T Use<T>(Func<byte[], T> f)
        {
            var k = new byte[N];
            var pin = GCHandle.Alloc(k, GCHandleType.Pinned); // the GC can't leave a copy behind by moving it
            try
            {
                lock (this)
                {
                    if (p == IntPtr.Zero) throw new InvalidOperationException("locked");
                    if (!CryptUnprotectMemory(p, N, 0)) throw new CryptographicException("CryptUnprotectMemory failed");
                    Marshal.Copy(p, k, 0, N);
                    CryptProtectMemory(p, N, 0);
                }
                return f(k);
            }
            finally { Array.Clear(k, 0, N); pin.Free(); }
        }

        public void Dispose()
        {
            lock (this)
            {
                if (p == IntPtr.Zero) return;
                Marshal.Copy(new byte[N], 0, p, N);
                VirtualUnlock(p, (UIntPtr)PAGE);
                VirtualFree(p, UIntPtr.Zero, 0x8000 /* MEM_RELEASE */);
                p = IntPtr.Zero;
            }
        }
    }

    static class Bytes
    {
        public static byte[] Concat(params byte[][] parts)
        {
            int n = 0; foreach (var p in parts) n += p.Length;
            var r = new byte[n]; int o = 0;
            foreach (var p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
            return r;
        }
        public static byte[] Slice(byte[] a, int off, int len) { var r = new byte[len]; Buffer.BlockCopy(a, off, r, 0, len); return r; }
        public static bool Equal(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0; for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }
        public static void Wipe(byte[] a) { if (a != null) Array.Clear(a, 0, a.Length); }
        public static bool StartsWith(byte[] a, byte[] prefix)
        {
            if (a.Length < prefix.Length) return false;
            for (int i = 0; i < prefix.Length; i++) if (a[i] != prefix[i]) return false;
            return true;
        }
        // Big-endian helpers matching Java's DataOutputStream / ByteBuffer.
        public static void PutInt(System.IO.Stream s, int v) { s.WriteByte((byte)(v >> 24)); s.WriteByte((byte)(v >> 16)); s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
        public static void PutShort(System.IO.Stream s, int v) { s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
        public static void PutLong(System.IO.Stream s, long v) { for (int i = 7; i >= 0; i--) s.WriteByte((byte)(v >> (8 * i))); }
        public static int GetInt(byte[] b, int o) { return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }
    }

    /// <summary>Small JSON helpers on top of the framework's JavaScriptSerializer.</summary>
    static class Json
    {
        static JavaScriptSerializer S() { return new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 256 }; }
        public static string Quote(string s) { return S().Serialize(s ?? ""); }
        public static string Write(object o) { return S().Serialize(o); }
        public static Dictionary<string, object> Obj(string json) { return (Dictionary<string, object>)S().DeserializeObject(json); }
        public static object Parse(string json) { return S().DeserializeObject(json); }

        public static string Str(IDictionary<string, object> o, string k, string def = null) { object v; return o != null && o.TryGetValue(k, out v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : def; }
        public static bool Bool(IDictionary<string, object> o, string k) { object v; return o != null && o.TryGetValue(k, out v) && v is bool && (bool)v; }
        public static int Int(IDictionary<string, object> o, string k, int def)
        {
            object v; if (o == null || !o.TryGetValue(k, out v) || v == null) return def;
            try { return Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture); } catch { return def; }
        }
        public static Dictionary<string, object> O(IDictionary<string, object> o, string k) { object v; return o != null && o.TryGetValue(k, out v) ? v as Dictionary<string, object> : null; }
        public static object[] A(IDictionary<string, object> o, string k) { object v; return o != null && o.TryGetValue(k, out v) ? v as object[] : null; }
    }

    /// <summary>Result object for the page: {"ok":true,...}. Keeps insertion order like org.json does closely enough.</summary>
    sealed class JObj : IEnumerable
    {
        readonly Dictionary<string, object> d = new Dictionary<string, object>();
        public static JObj Ok() { return new JObj().Put("ok", true); }
        public static JObj Err(string code) { return new JObj().Put("ok", false).Put("error", code); }
        public JObj Put(string k, object v) { d[k] = v; return this; }
        public bool IsOk { get { object v; return d.TryGetValue("ok", out v) && v is bool && (bool)v; } }
        public override string ToString() { return Json.Write(d); }
        public IEnumerator GetEnumerator() { return d.GetEnumerator(); }
    }
}

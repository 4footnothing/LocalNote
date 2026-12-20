using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LocalNote
{
    /// <summary>AES-256-GCM (OpenSSL through .NET). Output = ciphertext || 16-byte tag, the same layout as Java's Cipher.doFinal.</summary>
    static class AesGcm
    {
        public class TagMismatch : CryptographicException { public TagMismatch() : base("authentication tag mismatch") { } }

        public static byte[] Encrypt(byte[] key, byte[] iv, byte[] aad, byte[] plain, int off = 0, int len = -1)
        {
            if (len < 0) len = plain.Length - off;
            byte[] output = new byte[len + 16];
            using (var g = new System.Security.Cryptography.AesGcm(key, 16))
                g.Encrypt(iv, plain.AsSpan(off, len), output.AsSpan(0, len), output.AsSpan(len, 16), aad);
            return output;
        }

        /// <summary>Decrypts ciphertext||tag. Throws TagMismatch when the key, AAD or data are wrong.</summary>
        public static byte[] Decrypt(byte[] key, byte[] iv, byte[] aad, byte[] data, int off = 0, int len = -1)
        {
            if (len < 0) len = data.Length - off;
            if (len < 16) throw new TagMismatch();
            int ctLen = len - 16;
            byte[] output = new byte[ctLen];
            try
            {
                using (var g = new System.Security.Cryptography.AesGcm(key, 16))
                    g.Decrypt(iv, data.AsSpan(off, ctLen), data.AsSpan(off + ctLen, 16), output, aad);
            }
            catch (AuthenticationTagMismatchException) { throw new TagMismatch(); }
            return output;
        }
    }

    static class Rand
    {
        public static byte[] Bytes(int n) { return RandomNumberGenerator.GetBytes(n); }
        public static string Hex(byte[] b) { return Convert.ToHexString(b).ToLowerInvariant(); }
    }

    /// <summary>
    /// The data key while unlocked, in its own page of native memory that's locked out of swap (mlock) and left out of
    /// core dumps (MADV_DONTDUMP). It's copied into a pinned array only for each operation, then wiped.
    /// Unlike Windows (CryptProtectMemory) there's no per-process memory encryption on Linux, so a process allowed to read
    /// this one's memory (root) sees the key; the app makes itself non-dumpable so other programs of yours can't.
    /// </summary>
    sealed unsafe class KeyBox : IDisposable
    {
        [DllImport("libc", SetLastError = true)] static extern int mlock(void* addr, UIntPtr len);
        [DllImport("libc", SetLastError = true)] static extern int munlock(void* addr, UIntPtr len);
        [DllImport("libc", SetLastError = true)] static extern int madvise(void* addr, UIntPtr len, int advice);
        const int N = 32, PAGE = 4096, MADV_DONTDUMP = 16;
        byte* p;

        public KeyBox(byte[] key)
        {
            if (key == null || key.Length != N) throw new ArgumentException("key");
            p = (byte*)NativeMemory.AlignedAlloc(PAGE, PAGE);
            NativeMemory.Clear(p, PAGE);
            if (OperatingSystem.IsLinux()) { mlock(p, (UIntPtr)PAGE); madvise(p, (UIntPtr)PAGE, MADV_DONTDUMP); } // best effort: RLIMIT_MEMLOCK allows a few pages
            Marshal.Copy(key, 0, (IntPtr)p, N);
        }

        /// <summary>Runs f with the plain key in a pinned array that's wiped as soon as f returns.</summary>
        public T Use<T>(Func<byte[], T> f)
        {
            var k = GC.AllocateArray<byte>(N, pinned: true); // the GC can't leave a copy behind by moving it
            try
            {
                lock (this)
                {
                    if (p == null) throw new InvalidOperationException("locked");
                    Marshal.Copy((IntPtr)p, k, 0, N);
                }
                return f(k);
            }
            finally { CryptographicOperations.ZeroMemory(k); }
        }

        public void Dispose()
        {
            lock (this)
            {
                if (p == null) return;
                NativeMemory.Clear(p, PAGE);
                if (OperatingSystem.IsLinux()) munlock(p, (UIntPtr)PAGE);
                NativeMemory.AlignedFree(p);
                p = null;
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
        public static bool Equal(byte[] a, byte[] b) { return a != null && b != null && CryptographicOperations.FixedTimeEquals(a, b); }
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

    /// <summary>
    /// Small JSON helpers with the shapes the Windows version gets from JavaScriptSerializer: objects are
    /// Dictionary&lt;string, object&gt;, arrays object[], numbers int, long or double.
    /// </summary>
    static class Json
    {
        public static string Quote(string s) { var sb = new StringBuilder(); Str(sb, s ?? ""); return sb.ToString(); }
        public static string Write(object o) { var sb = new StringBuilder(); Val(sb, o); return sb.ToString(); }
        public static Dictionary<string, object> Obj(string json) { return (Dictionary<string, object>)Parse(json); }
        public static object Parse(string json)
        {
            using (var d = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 256 })) return From(d.RootElement);
        }

        static object From(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.Object:
                    var o = new Dictionary<string, object>();
                    foreach (var p in e.EnumerateObject()) o[p.Name] = From(p.Value);
                    return o;
                case JsonValueKind.Array:
                    var a = new List<object>();
                    foreach (var x in e.EnumerateArray()) a.Add(From(x));
                    return a.ToArray();
                case JsonValueKind.String: return e.GetString();
                case JsonValueKind.Number:
                    int i; long l;
                    if (e.TryGetInt32(out i)) return i;
                    if (e.TryGetInt64(out l)) return l;
                    return e.GetDouble();
                case JsonValueKind.True: return true;
                case JsonValueKind.False: return false;
                default: return null;
            }
        }

        static void Val(StringBuilder sb, object o)
        {
            switch (o)
            {
                case null: sb.Append("null"); break;
                case string s: Str(sb, s); break;
                case bool b: sb.Append(b ? "true" : "false"); break;
                case int or long or short or byte or uint or ulong or decimal: sb.Append(Convert.ToString(o, CultureInfo.InvariantCulture)); break;
                case double or float:
                    double d = Convert.ToDouble(o, CultureInfo.InvariantCulture);
                    sb.Append(double.IsFinite(d) ? d.ToString("R", CultureInfo.InvariantCulture) : "null"); break;
                case JObj j: sb.Append(j.ToString()); break;
                case IDictionary<string, object> m:
                    sb.Append('{'); bool first = true;
                    foreach (var kv in m) { if (!first) sb.Append(','); first = false; Str(sb, kv.Key); sb.Append(':'); Val(sb, kv.Value); }
                    sb.Append('}'); break;
                case IEnumerable e:
                    sb.Append('['); bool f = true;
                    foreach (var x in e) { if (!f) sb.Append(','); f = false; Val(sb, x); }
                    sb.Append(']'); break;
                default: Str(sb, Convert.ToString(o, CultureInfo.InvariantCulture)); break;
            }
        }

        // Escapes like JavaScriptSerializer (< > & ' too), plus U+2028/2029, so the result is safe inside a <script> or a JS string.
        static void Str(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (c < 0x20 || c == '<' || c == '>' || c == '&' || c == '\'' || c == '\u2028' || c == '\u2029') sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        public static string Str(IDictionary<string, object> o, string k, string def = null) { object v; return o != null && o.TryGetValue(k, out v) && v != null ? Convert.ToString(v, CultureInfo.InvariantCulture) : def; }
        public static bool Bool(IDictionary<string, object> o, string k) { object v; return o != null && o.TryGetValue(k, out v) && v is bool && (bool)v; }
        public static int Int(IDictionary<string, object> o, string k, int def)
        {
            object v; if (o == null || !o.TryGetValue(k, out v) || v == null) return def;
            try { return Convert.ToInt32(v, CultureInfo.InvariantCulture); } catch { return def; }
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

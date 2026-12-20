using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LocalNote
{
    /// <summary>
    /// The encrypted transfer file (.pnt), byte-for-byte the same format as the Android app's Transfer.java,
    /// so files move both ways between Windows and Android.
    ///   header = "PNT1" | version(1) | kdfType(1) | pinLength(1) | iterations(4) | memoryKiB(4) | lanes(1) | salt(16) | noncePrefix(8)
    ///   chunk  = final(1) | length(4) | AES-256-GCM ciphertext of up to 1 MiB
    ///            iv = noncePrefix | chunkIndex(4), associated data = header | chunkIndex(4) | final(1)
    /// Decrypted payload: "PNP1" then records kind(1) | nameLength(2) | name | dataLength(8) | data, ending with kind 0.
    /// Kind 5 (backup, Windows 0.12.0 / Linux 0.5.0): a video or sound clip, up to 128 MiB. Only backups carry them; older readers skip the kind.
    /// kdfType 2: key = Argon2id(PIN, salt). kdfType 3 (transfer code, 0.10.0 / Linux 0.3.0 / Android 1.7.0): key = Argon2id(PIN | 0x00 | code,
    /// salt), where the code is 16 random Crockford base32 characters (80 bits) shown once on the sending device. Then a copy of the file
    /// can't be guessed offline whatever the PIN; older versions reject such a file as "bad transfer header".
    /// </summary>
    static class Transfer
    {
        static readonly byte[] MAGIC = Encoding.ASCII.GetBytes("PNT1"), PAYLOAD_MAGIC = Encoding.ASCII.GetBytes("PNP1");
        const int KIND_END = 0, KIND_META = 1, KIND_DATA = 2, KIND_LOG = 3, KIND_IMAGE = 4, KIND_MEDIA = 5;
        const int CHUNK = 1 << 20;
        const long MAX_RECORD = 64L << 20, MAX_MEDIA_RECORD = 128L << 20;
        const int HEADER_LEN = 4 + 1 + 1 + 1 + 4 + 4 + 1 + 16 + 8;

        public class WrongPin : IOException { public WrongPin() : base("wrong PIN") { } }

        public const int KDF_ARGON2ID_CODE = 3;
        /// <summary>Files without a code: heavier than the vault's 64 MiB (each offline guess costs more), still fine for phones (Android 1.3+ read the settings from the header).</summary>
        public static readonly Kdf ARGON_TRANSFER = new Kdf(Vault.KDF_ARGON2ID, 4, 128 * 1024, 4, Vault.PIN_LENGTH);
        const string CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32: no I, L, O, U
        const int CODE_LENGTH = 16;

        /// <summary>A new transfer code: 16 characters, 5 random bits each (80 bits).</summary>
        public static string NewCode()
        {
            var sb = new StringBuilder(CODE_LENGTH);
            foreach (byte b in Rand.Bytes(CODE_LENGTH)) sb.Append(CODE_ALPHABET[b & 31]); // 256 is a multiple of 32: no bias
            return sb.ToString();
        }

        /// <summary>Typed code → canonical form, forgiving case, spaces, dashes and O/0, I/L/1 mix-ups; null if it can't be a code.</summary>
        public static string NormalizeCode(string s)
        {
            if (s == null) return null;
            var sb = new StringBuilder();
            foreach (char c0 in s.ToUpperInvariant())
            {
                char c = c0 == 'O' ? '0' : c0 == 'I' || c0 == 'L' ? '1' : c0;
                if (c == ' ' || c == '-') continue;
                if (CODE_ALPHABET.IndexOf(c) < 0) return null;
                sb.Append(c);
            }
            return sb.Length == CODE_LENGTH ? sb.ToString() : null;
        }

        public static string FormatCode(string c) { return c.Substring(0, 4) + "-" + c.Substring(4, 4) + "-" + c.Substring(8, 4) + "-" + c.Substring(12, 4); }

        static byte[] Key(string pin, string code, byte[] salt, Kdf kdf)
        {
            if (kdf.Type != KDF_ARGON2ID_CODE) return Vault.Derive(pin, salt, kdf);
            if (code == null) throw new IOException("this transfer file needs its transfer code");
            byte[] pw = Encoding.UTF8.GetBytes(pin + "\0" + code);
            try { return Argon2.Hash(pw, salt, kdf.Iterations, kdf.MemKiB, kdf.Lanes, 32); }
            finally { Bytes.Wipe(pw); }
        }

        public interface ISink { void Meta(string json); void Data(string json); void Log(string json); void Image(string id, byte[] bytes); void Media(string id, byte[] bytes); }

        public sealed class Header
        {
            public byte[] Raw; public int KdfType, PinLength, Iterations, MemKiB, Lanes; public byte[] Salt, NoncePrefix;
            public bool NeedsCode { get { return KdfType == KDF_ARGON2ID_CODE; } }
            public Kdf Kdf { get { return new Kdf(KdfType, Iterations, MemKiB, Lanes, PinLength); } }
        }

        public static void Write(Stream output, string pin, Kdf kdf, string meta, string data, string log, IList<string> imageIds, Func<string, byte[]> images)
        {
            Write(output, pin, null, kdf, meta, data, log, imageIds, images);
        }

        /// <summary>code: null for a PIN-only file, else a NewCode() (the file then needs PIN and code). mediaIds/media: clips, for backups only.</summary>
        public static void Write(Stream output, string pin, string code, Kdf kdf, string meta, string data, string log, IList<string> imageIds, Func<string, byte[]> images,
            IList<string> mediaIds = null, Func<string, byte[]> media = null)
        {
            if (code != null) kdf = new Kdf(KDF_ARGON2ID_CODE, kdf.Iterations, kdf.MemKiB, kdf.Lanes, kdf.PinLength);
            byte[] salt = Rand.Bytes(16), prefix = Rand.Bytes(8);
            var hb = new MemoryStream();
            hb.Write(MAGIC, 0, 4); hb.WriteByte(1); hb.WriteByte((byte)kdf.Type); hb.WriteByte((byte)kdf.PinLength);
            Bytes.PutInt(hb, kdf.Iterations); Bytes.PutInt(hb, kdf.MemKiB); hb.WriteByte((byte)kdf.Lanes); hb.Write(salt, 0, 16); hb.Write(prefix, 0, 8);
            byte[] header = hb.ToArray();
            byte[] key = Key(pin, code, salt, kdf);
            try
            {
                output.Write(header, 0, header.Length);
                var cw = new ChunkWriter(output, key, header, prefix);
                cw.Write(PAYLOAD_MAGIC, 0, 4);
                Record(cw, KIND_META, "meta", Encoding.UTF8.GetBytes(meta));
                Record(cw, KIND_DATA, "data", Encoding.UTF8.GetBytes(data));
                Record(cw, KIND_LOG, "log", Encoding.UTF8.GetBytes(log));
                foreach (var id in imageIds)
                {
                    byte[] img = images(id);
                    if (img != null) Record(cw, KIND_IMAGE, id, img);
                }
                if (mediaIds != null) foreach (var id in mediaIds) Record(cw, KIND_MEDIA, id, media(id));
                cw.WriteByte(KIND_END);
                cw.Finish();
            }
            finally { Bytes.Wipe(key); }
        }

        static void Record(Stream p, int kind, string name, byte[] data)
        {
            byte[] n = Encoding.UTF8.GetBytes(name);
            p.WriteByte((byte)kind);
            Bytes.PutShort(p, n.Length);
            p.Write(n, 0, n.Length);
            Bytes.PutLong(p, data.Length);
            p.Write(data, 0, data.Length);
        }

        sealed class ChunkWriter : Stream
        {
            readonly Stream output; readonly byte[] key, header, prefix, buf = new byte[CHUNK];
            int len, index;
            public ChunkWriter(Stream output, byte[] key, byte[] header, byte[] prefix) { this.output = output; this.key = key; this.header = header; this.prefix = prefix; }
            public override void Write(byte[] b, int off, int n)
            {
                while (n > 0)
                {
                    if (len == CHUNK) Emit(false);
                    int k = Math.Min(n, CHUNK - len);
                    Buffer.BlockCopy(b, off, buf, len, k);
                    len += k; off += k; n -= k;
                }
            }
            public override void WriteByte(byte b) { if (len == CHUNK) Emit(false); buf[len++] = b; }
            public void Finish() { Emit(true); output.Flush(); Array.Clear(buf, 0, buf.Length); }
            void Emit(bool last)
            {
                byte[] ct = AesGcm.Encrypt(key, Iv(prefix, index), Aad(header, index, last), buf, 0, len);
                output.WriteByte((byte)(last ? 1 : 0));
                Bytes.PutInt(output, ct.Length);
                output.Write(ct, 0, ct.Length);
                index++; len = 0;
            }
            public override bool CanRead { get { return false; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return true; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override int Read(byte[] b, int o, int c) { throw new NotSupportedException(); }
            public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
            public override void SetLength(long v) { throw new NotSupportedException(); }
        }

        static void ReadFully(Stream s, byte[] b, int off, int n)
        {
            while (n > 0) { int k = s.Read(b, off, n); if (k <= 0) throw new EndOfStreamException(); off += k; n -= k; }
        }
        static byte[] ReadN(Stream s, int n) { var b = new byte[n]; ReadFully(s, b, 0, n); return b; }
        static int ReadByteOrEof(Stream s) { int b = s.ReadByte(); if (b < 0) throw new EndOfStreamException(); return b; }

        public static Header ReadHeader(Stream input)
        {
            byte[] raw = ReadN(input, HEADER_LEN);
            if (!Bytes.StartsWith(raw, MAGIC)) throw new IOException("not a transfer file");
            if (raw[4] != 1) throw new IOException("made by a newer version of LocalNote");
            var h = new Header
            {
                Raw = raw, KdfType = (sbyte)raw[5], PinLength = (sbyte)raw[6], Iterations = Bytes.GetInt(raw, 7), MemKiB = Bytes.GetInt(raw, 11), Lanes = (sbyte)raw[15],
                Salt = Bytes.Slice(raw, 16, 16), NoncePrefix = Bytes.Slice(raw, 32, 8)
            };
            if ((h.KdfType != Vault.KDF_ARGON2ID && h.KdfType != KDF_ARGON2ID_CODE) || h.Iterations < 1 || h.Iterations > 20 || h.MemKiB < 8192 || h.MemKiB > 1 << 20
                || h.Lanes < 1 || h.Lanes > 16 || h.PinLength < 4 || h.PinLength > 16) throw new IOException("bad transfer header");
            return h;
        }

        public static void Read(Stream input, string pin, ISink sink) { Read(input, pin, null, sink); }

        /// <summary>A wrong PIN or code shows up as WrongPin (the first chunk doesn't open).</summary>
        public static void Read(Stream input, string pin, string code, ISink sink)
        {
            Header h = ReadHeader(input);
            byte[] key = Key(pin, code, h.Salt, h.Kdf);
            try
            {
                var cr = new ChunkReader(input, key, h.Raw, h.NoncePrefix);
                if (!Bytes.Equal(ReadN(cr, 4), PAYLOAD_MAGIC)) throw new IOException("bad payload");
                while (true)
                {
                    int kind = ReadByteOrEof(cr);
                    if (kind == KIND_END) break;
                    var nl = ReadN(cr, 2);
                    byte[] n = ReadN(cr, (nl[0] << 8) | nl[1]);
                    var sl = ReadN(cr, 8);
                    long size = 0; for (int i = 0; i < 8; i++) size = (size << 8) | sl[i];
                    if (size < 0 || size > (kind == KIND_MEDIA ? MAX_MEDIA_RECORD : MAX_RECORD)) throw new IOException("bad record");
                    byte[] data = ReadN(cr, (int)size);
                    string name = Encoding.UTF8.GetString(n);
                    switch (kind)
                    {
                        case KIND_META: sink.Meta(Encoding.UTF8.GetString(data)); break;
                        case KIND_DATA: sink.Data(Encoding.UTF8.GetString(data)); break;
                        case KIND_LOG: sink.Log(Encoding.UTF8.GetString(data)); break;
                        case KIND_IMAGE: sink.Image(name, data); break;
                        case KIND_MEDIA: sink.Media(name, data); break;
                        default: break; // unknown record from a newer version: skip
                    }
                }
                cr.ExpectEnd();
            }
            finally { Bytes.Wipe(key); }
        }

        sealed class ChunkReader : Stream
        {
            readonly Stream input; readonly byte[] key, header, prefix;
            byte[] plain = new byte[0]; int pos, index; bool finished;
            public ChunkReader(Stream input, byte[] key, byte[] header, byte[] prefix) { this.input = input; this.key = key; this.header = header; this.prefix = prefix; }

            bool Fill()
            {
                while (pos >= plain.Length)
                {
                    if (finished) return false;
                    int flag = input.ReadByte();
                    if (flag < 0) throw new IOException("the transfer file is incomplete");
                    int len;
                    try { len = Bytes.GetInt(ReadN(input, 4), 0); } catch (EndOfStreamException) { throw new IOException("the transfer file is incomplete"); }
                    if (len < 16 || len > CHUNK + 16 || (flag != 0 && flag != 1)) throw new IOException("damaged transfer file");
                    byte[] ct;
                    try { ct = ReadN(input, len); } catch (EndOfStreamException) { throw new IOException("the transfer file is incomplete"); }
                    try { plain = AesGcm.Decrypt(key, Iv(prefix, index), Aad(header, index, flag == 1), ct); }
                    catch (AesGcm.TagMismatch) { if (index == 0) throw new WrongPin(); throw new IOException("damaged transfer file"); }
                    pos = 0; index++; finished = flag == 1;
                }
                return true;
            }
            public override int ReadByte() { if (!Fill()) return -1; return plain[pos++]; }
            public override int Read(byte[] b, int off, int n)
            {
                if (n == 0) return 0;
                if (!Fill()) return 0;
                int k = Math.Min(n, plain.Length - pos);
                Buffer.BlockCopy(plain, pos, b, off, k);
                pos += k;
                return k;
            }
            public void ExpectEnd()
            {
                if (pos < plain.Length || Fill()) throw new IOException("unexpected data after the end");
                if (!finished) throw new IOException("the transfer file is incomplete");
            }
            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
            public override void Flush() { }
            public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
            public override void SetLength(long v) { throw new NotSupportedException(); }
            public override void Write(byte[] b, int o, int c) { throw new NotSupportedException(); }
        }

        static byte[] Iv(byte[] prefix, int index)
        {
            var iv = new byte[12];
            Buffer.BlockCopy(prefix, 0, iv, 0, 8);
            iv[8] = (byte)(index >> 24); iv[9] = (byte)(index >> 16); iv[10] = (byte)(index >> 8); iv[11] = (byte)index;
            return iv;
        }

        static byte[] Aad(byte[] header, int index, bool last)
        {
            var a = new byte[header.Length + 5];
            Buffer.BlockCopy(header, 0, a, 0, header.Length);
            int o = header.Length;
            a[o] = (byte)(index >> 24); a[o + 1] = (byte)(index >> 16); a[o + 2] = (byte)(index >> 8); a[o + 3] = (byte)index;
            a[o + 4] = (byte)(last ? 1 : 0);
            return a;
        }
    }
}

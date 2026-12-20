using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace LocalNote
{
    /// <summary>
    /// Removes what a video or sound clip says about where, when and on what it was recorded, without re-encoding:
    /// MP4/MOV/M4A: user-data, metadata and XMP boxes are blanked into "free" boxes of the same size (so no sample
    /// offset moves), creation times are zeroed, and timed-metadata tracks (GPS from GoPro, phones, 360 cameras) are
    /// unlinked and their samples zeroed. MP3: ID3v1/v2 and APE tags are cut off. WAV: only fmt, fact and data are kept.
    /// Anything else, or a file that doesn't parse, is refused rather than stored with its metadata.
    /// </summary>
    static class Media
    {
        public const int MAX_BYTES = 100 * 1024 * 1024; // shortcut: a clip is encrypted whole, in memory; chunk it if bigger clips are needed
        public const string FILTER = "Videos and sounds (*.mp4;*.m4v;*.mov;*.m4a;*.mp3;*.wav)|*.mp4;*.m4v;*.mov;*.m4a;*.mp3;*.wav";

        /// <summary>Cleans b in place where it can (returns it, or a shorter copy). kind: "video" or "audio".</summary>
        public static byte[] Clean(byte[] b, string ext, out string kind)
        {
            switch ((ext ?? "").ToLowerInvariant())
            {
                case ".mp4": case ".m4v": case ".mov": kind = "video"; return Bmff(b);
                case ".m4a": kind = "audio"; return Bmff(b);
                case ".mp3": kind = "audio"; return Mp3(b);
                case ".wav": kind = "audio"; return Wav(b);
            }
            throw new InvalidDataException("unsupported");
        }

        /// <summary>What to tell the player the bytes are.</summary>
        public static string Mime(byte[] b)
        {
            if (b.Length > 12 && Ascii(b, 4, 4) == "ftyp") return "video/mp4";
            if (b.Length > 12 && Ascii(b, 0, 4) == "RIFF") return "audio/wav";
            return "audio/mpeg";
        }

        static string Ascii(byte[] b, int pos, int n) { return Encoding.ASCII.GetString(b, pos, n); }
        static uint U32(byte[] b, long p) { return (uint)(b[p] << 24 | b[p + 1] << 16 | b[p + 2] << 8 | b[p + 3]); }
        static ulong U64(byte[] b, long p) { return (ulong)U32(b, p) << 32 | U32(b, p + 4); }
        static void Zero(byte[] b, long from, long n) { if (from < 0 || n < 0 || from + n > b.Length) throw new InvalidDataException("bad offsets"); Array.Clear(b, (int)from, (int)n); }

        // ------------------------------------------------------------------ MP4 / MOV / M4A (ISO base media)

        static readonly HashSet<string> Containers = new HashSet<string> { "moov", "trak", "mdia", "minf", "stbl", "edts", "dinf", "moof", "traf", "mvex" };
        static readonly HashSet<string> Strip = new HashSet<string> { "udta", "meta", "uuid", "XMP_" };
        static readonly HashSet<string> MetaHandlers = new HashSet<string> { "meta", "camm" }; // timed metadata: GPS, sensor data

        sealed class Track { public string Handler; public long Stco = -1, Co64 = -1, Stsc = -1, Stsz = -1; }

        static byte[] Bmff(byte[] b)
        {
            if (b.Length < 16 || Ascii(b, 4, 4) != "ftyp") throw new InvalidDataException("not MP4");
            bool moov = false;
            Walk(b, 0, b.Length, null, null, ref moov);
            if (!moov) throw new InvalidDataException("no moov");
            return b;
        }

        static void Walk(byte[] b, long start, long end, string parent, Track trak, ref bool moov)
        {
            long pos = start;
            while (end - pos >= 8)
            {
                long size = U32(b, pos), hdr = 8;
                string type = Ascii(b, (int)pos + 4, 4);
                if (size == 1) { if (end - pos < 16) throw new InvalidDataException("bad box"); size = (long)U64(b, pos + 8); hdr = 16; }
                else if (size == 0) size = end - pos;
                if (size < hdr || size > end - pos) throw new InvalidDataException("bad box size");
                long body = pos + hdr, len = size - hdr;
                if (type == "moov") moov = true;
                if (Strip.Contains(type))
                {
                    Encoding.ASCII.GetBytes("free", 0, 4, b, (int)pos + 4);
                    Zero(b, body, len);
                }
                else if (type == "free" || type == "skip" || type == "wide") Zero(b, body, len); // padding can hold leftovers from editing apps
                else if (type == "mvhd" || type == "tkhd" || type == "mdhd")
                {
                    if (len < 4) throw new InvalidDataException("bad header box");
                    Zero(b, body + 4, b[body] == 1 ? 16 : 8); // creation and modification time
                }
                else if (type == "hdlr" && parent == "mdia" && trak != null && len >= 12) trak.Handler = Ascii(b, (int)body + 8, 4);
                else if (trak != null && type == "stco") trak.Stco = body;
                else if (trak != null && type == "co64") trak.Co64 = body;
                else if (trak != null && type == "stsc") trak.Stsc = body;
                else if (trak != null && type == "stsz") trak.Stsz = body;
                else if (type == "trak")
                {
                    var t = new Track();
                    Walk(b, body, body + len, type, t, ref moov);
                    if (t.Handler != null && MetaHandlers.Contains(t.Handler))
                    {
                        ZeroSamples(b, t);
                        Encoding.ASCII.GetBytes("free", 0, 4, b, (int)pos + 4); // players skip it; its tables were walked above
                        Zero(b, body, len);
                    }
                }
                else if (Containers.Contains(type)) Walk(b, body, body + len, type, trak, ref moov);
                pos += size;
            }
        }

        /// <summary>Zeroes every sample of a track in mdat, using its chunk offsets, chunk map and sample sizes.</summary>
        static void ZeroSamples(byte[] b, Track t)
        {
            if ((t.Stco < 0 && t.Co64 < 0) || t.Stsc < 0 || t.Stsz < 0) throw new InvalidDataException("metadata track without sample tables"); // e.g. fragmented MP4
            long chunks = U32(b, (t.Stco >= 0 ? t.Stco : t.Co64) + 4), maps = U32(b, t.Stsc + 4);
            uint fixedSize = U32(b, t.Stsz + 4); long samples = U32(b, t.Stsz + 8), sample = 0;
            for (long c = 1; c <= chunks; c++)
            {
                long perChunk = 0;
                for (long m = 0; m < maps; m++) { long e = t.Stsc + 8 + m * 12; if (U32(b, e) <= c) perChunk = U32(b, e + 4); else break; }
                long off = t.Stco >= 0 ? U32(b, t.Stco + 8 + (c - 1) * 4) : (long)U64(b, t.Co64 + 8 + (c - 1) * 8);
                for (long s = 0; s < perChunk && sample < samples; s++, sample++)
                {
                    long n = fixedSize != 0 ? fixedSize : U32(b, t.Stsz + 12 + sample * 4);
                    Zero(b, off, n);
                    off += n;
                }
            }
        }

        // ------------------------------------------------------------------ MP3

        static byte[] Mp3(byte[] b)
        {
            long start = 0, end = b.Length;
            while (end - start >= 10 && b[start] == 'I' && b[start + 1] == 'D' && b[start + 2] == '3') // ID3v2, possibly more than one
                start += 10 + ((b[start + 6] & 0x7f) << 21 | (b[start + 7] & 0x7f) << 14 | (b[start + 8] & 0x7f) << 7 | (b[start + 9] & 0x7f)) + ((b[start + 5] & 0x10) != 0 ? 10 : 0);
            if (end - start >= 128 && Ascii(b, (int)end - 128, 3) == "TAG") end -= 128; // ID3v1
            if (end - start >= 32 && Ascii(b, (int)end - 32, 8) == "APETAGEX")
                end -= BitConverter.ToUInt32(b, (int)end - 20) + ((BitConverter.ToUInt32(b, (int)end - 12) & 0x80000000) != 0 ? 32 : 0);
            long sync = start;
            while (sync < Math.Min(end - 1, start + 4096) && !(b[sync] == 0xFF && (b[sync + 1] & 0xE0) == 0xE0)) sync++;
            if (sync >= end - 1 || b[sync] != 0xFF || (b[sync + 1] & 0xE0) != 0xE0) throw new InvalidDataException("not MP3");
            var o = new byte[end - sync];
            Array.Copy(b, sync, o, 0, o.Length);
            return o;
        }

        // ------------------------------------------------------------------ WAV

        static byte[] Wav(byte[] b)
        {
            if (b.Length < 12 || Ascii(b, 0, 4) != "RIFF" || Ascii(b, 8, 4) != "WAVE") throw new InvalidDataException("not WAV");
            var o = new MemoryStream();
            o.Write(b, 0, 12);
            bool fmt = false, data = false;
            long pos = 12;
            while (b.Length - pos >= 8)
            {
                string id = Ascii(b, (int)pos, 4);
                long len = BitConverter.ToUInt32(b, (int)pos + 4), n = Math.Min(len, b.Length - pos - 8); // a cut-off data chunk keeps what's there
                if (id == "fmt " || id == "data" || id == "fact") // everything else (LIST/INFO, bext, iXML, id3…) is dropped
                {
                    o.Write(b, (int)pos, 4); o.Write(BitConverter.GetBytes((uint)n), 0, 4); o.Write(b, (int)pos + 8, (int)n);
                    if ((n & 1) != 0) o.WriteByte(0);
                    fmt |= id == "fmt "; data |= id == "data";
                }
                pos += 8 + len + (len & 1);
            }
            if (!fmt || !data) throw new InvalidDataException("not WAV");
            byte[] r = o.ToArray();
            Array.Copy(BitConverter.GetBytes((uint)(r.Length - 8)), 0, r, 4, 4);
            return r;
        }
    }
}

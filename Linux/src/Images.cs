using System;
using System.IO;
using System.Runtime.InteropServices;

namespace LocalNote
{
    /// <summary>
    /// Shrinks a picked photo to at most 1600px, applies its EXIF rotation and re-encodes it (JPEG 85, or PNG for transparent
    /// PNG/GIF/WebP), with gdk-pixbuf, which comes with GTK. A freshly encoded image carries no EXIF or location data.
    /// Decodes whatever gdk-pixbuf loaders the system has (JPEG, PNG, GIF, BMP, TIFF; WebP/HEIC/AVIF when installed).
    /// </summary>
    static unsafe class Images
    {
        public sealed class Result { public byte[] Bytes; public int Width, Height; public bool Png; }

        public static Result Process(byte[] raw, string ext)
        {
            IntPtr loader = N.gdk_pixbuf_loader_new(), err, src = IntPtr.Zero, oriented = IntPtr.Zero, scaled = IntPtr.Zero, flat = IntPtr.Zero;
            try
            {
                bool ok;
                fixed (byte* p = raw) ok = N.gdk_pixbuf_loader_write(loader, p, (nuint)raw.Length, out err) != 0;
                if (err != IntPtr.Zero) { N.g_error_free(err); err = IntPtr.Zero; } // GLib needs *error == NULL on the next call
                bool closed = N.gdk_pixbuf_loader_close(loader, out err) != 0; // always close, even after a failed write
                if (err != IntPtr.Zero) N.g_error_free(err);
                if (!ok || !closed) throw new IOException("not an image this system can read");
                src = N.gdk_pixbuf_loader_get_pixbuf(loader);
                if (src == IntPtr.Zero) throw new IOException("not an image");
                oriented = N.gdk_pixbuf_apply_embedded_orientation(src); // a new reference, rotated per EXIF
                int sw = N.gdk_pixbuf_get_width(oriented), sh = N.gdk_pixbuf_get_height(oriented);
                double scale = Math.Min(1.0, 1600.0 / Math.Max(sw, sh));
                int w = Math.Max(1, (int)Math.Round(sw * scale)), h = Math.Max(1, (int)Math.Round(sh * scale));
                scaled = N.gdk_pixbuf_scale_simple(oriented, w, h, N.INTERP_HYPER);
                string e = (ext ?? "").ToLowerInvariant();
                bool png = N.gdk_pixbuf_get_has_alpha(scaled) != 0 && (e == ".png" || e == ".gif" || e == ".webp");
                IntPtr outPix = scaled;
                if (!png)
                {
                    flat = N.gdk_pixbuf_new(0 /* RGB */, 0, 8, w, h); // no alpha: transparent areas become white, as on Windows
                    N.gdk_pixbuf_fill(flat, 0xffffffff);
                    N.gdk_pixbuf_composite(scaled, flat, 0, 0, w, h, 0, 0, 1, 1, N.INTERP_BILINEAR, 255);
                    outPix = flat;
                }
                return new Result { Bytes = Save(outPix, png), Width = w, Height = h, Png = png };
            }
            finally
            {
                foreach (var o in new[] { flat, scaled, oriented }) if (o != IntPtr.Zero) N.g_object_unref(o);
                N.g_object_unref(loader); // owns src
            }
        }

        static byte[] Save(IntPtr pixbuf, bool png)
        {
            IntPtr q = Marshal.StringToCoTaskMemUTF8("quality"), v = Marshal.StringToCoTaskMemUTF8("85");
            try
            {
                var keys = png ? new[] { IntPtr.Zero } : new[] { q, IntPtr.Zero };
                var values = png ? new[] { IntPtr.Zero } : new[] { v, IntPtr.Zero };
                IntPtr buf, err; nuint size;
                if (N.gdk_pixbuf_save_to_bufferv(pixbuf, out buf, out size, png ? "png" : "jpeg", keys, values, out err) == 0)
                {
                    if (err != IntPtr.Zero) N.g_error_free(err);
                    throw new IOException("couldn't encode the image");
                }
                try { var b = new byte[(int)size]; Marshal.Copy(buf, b, 0, b.Length); return b; }
                finally { N.g_free(buf); }
            }
            finally { Marshal.FreeCoTaskMem(q); Marshal.FreeCoTaskMem(v); }
        }
    }
}

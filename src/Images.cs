using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;

namespace PrivateNotes
{
    /// <summary>Shrinks a picked photo to at most 1600px, applies its EXIF rotation and re-encodes it (JPEG 85, or PNG for transparent PNG/GIF).</summary>
    static class Images
    {
        public sealed class Result { public byte[] Bytes; public int Width, Height; public bool Png; }

        // shortcut: GDI+ decodes JPEG/PNG/GIF/BMP/TIFF only; WebP/HEIC count as "failed" like an unreadable file. Use WIC (System.Windows.Media.Imaging) if those are needed.
        public static Result Process(byte[] raw, string ext)
        {
            using (var src = Image.FromStream(new MemoryStream(raw), false, true))
            {
                int rotate = 0;
                if (src.PropertyIdList.Contains(0x0112))
                {
                    int or = BitConverter.ToUInt16(src.GetPropertyItem(0x0112).Value, 0);
                    rotate = or == 6 ? 90 : or == 3 ? 180 : or == 8 ? 270 : 0;
                }
                float scale = Math.Min(1f, 1600f / Math.Max(src.Width, src.Height));
                int w = Math.Max(1, (int)Math.Round(src.Width * scale)), h = Math.Max(1, (int)Math.Round(src.Height * scale));
                bool alpha = Image.IsAlphaPixelFormat(src.PixelFormat) || (src.Flags & (int)ImageFlags.HasAlpha) != 0;
                string e = (ext ?? "").ToLowerInvariant();
                bool png = alpha && (e == ".png" || e == ".gif" || e == ".webp");
                using (var bmp = new Bitmap(w, h, png ? PixelFormat.Format32bppArgb : PixelFormat.Format24bppRgb))
                {
                    using (var g = Graphics.FromImage(bmp))
                    {
                        if (!png) g.Clear(Color.White);
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.DrawImage(src, 0, 0, w, h);
                    }
                    if (rotate == 90) bmp.RotateFlip(RotateFlipType.Rotate90FlipNone);
                    else if (rotate == 180) bmp.RotateFlip(RotateFlipType.Rotate180FlipNone);
                    else if (rotate == 270) bmp.RotateFlip(RotateFlipType.Rotate270FlipNone);
                    var bo = new MemoryStream();
                    if (png) bmp.Save(bo, ImageFormat.Png);
                    else
                    {
                        var codec = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
                        var ps = new EncoderParameters(1);
                        ps.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 85L);
                        bmp.Save(bo, codec, ps); // a fresh bitmap: no EXIF or location data is carried over
                    }
                    return new Result { Bytes = bo.ToArray(), Width = bmp.Width, Height = bmp.Height, Png = png };
                }
            }
        }
    }
}

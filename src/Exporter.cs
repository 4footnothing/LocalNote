using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace PrivateNotes
{
    /// <summary>Builds export files (Word .docx, plain text, zip of several) from the page model. Port of Exporter.java.</summary>
    static class Exporter
    {
        public sealed class Output { public string Name, Mime, Format; public byte[] Bytes; public int Count; }

        /// <summary>spec: {format:"txt"|"docx", name, files:[{name, text} | {name, doc:{title, blocks}}]}</summary>
        public static Output Build(Dictionary<string, object> spec, Func<string, byte[]> images)
        {
            string format = Json.Str(spec, "format");
            var files = Json.A(spec, "files");
            var output = new List<KeyValuePair<string, byte[]>>();
            var names = new HashSet<string>();
            foreach (Dictionary<string, object> f in files)
            {
                byte[] data = format == "docx" ? Docx(Json.O(f, "doc"), images) : Encoding.UTF8.GetBytes(Json.Str(f, "text", "").Replace("\n", "\r\n"));
                string name = SafeName(Json.Str(f, "name")), unique = name;
                for (int n = 2; names.Contains(unique); n++)
                {
                    int dot = name.LastIndexOf('.');
                    unique = name.Substring(0, dot) + " (" + n + ")" + name.Substring(dot);
                }
                names.Add(unique);
                output.Add(new KeyValuePair<string, byte[]>(unique, data));
            }
            var o = new Output { Count = output.Count, Format = format };
            if (output.Count == 1)
            {
                o.Name = output[0].Key; o.Bytes = output[0].Value;
                o.Mime = format == "docx" ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document" : "text/plain";
            }
            else
            {
                o.Name = SafeName(Json.Str(spec, "name", "Private Notes")) + ".zip";
                o.Bytes = Zip(output);
                o.Mime = "application/zip";
            }
            return o;
        }

        public static string SafeName(string s)
        {
            string n = s == null ? "" : Regex.Replace(Regex.Replace(s, "[\\\\/:*?\"<>|\\x00-\\x1f]", " "), "[ \\t\\n\\x0B\\f\\r]+", " ");
            n = n.Trim(' ', '\t', '\n', '\x0B', '\f', '\r');
            if (n.Length == 0 || n.StartsWith(".")) n = "Untitled" + n;
            return n.Length > 120 ? n.Substring(0, 120) : n;
        }

        static byte[] Zip(List<KeyValuePair<string, byte[]>> files)
        {
            var bo = new MemoryStream();
            using (var z = new ZipArchive(bo, ZipArchiveMode.Create, true, Encoding.UTF8))
                foreach (var e in files)
                    using (var s = z.CreateEntry(e.Key).Open()) s.Write(e.Value, 0, e.Value.Length);
            return bo.ToArray();
        }

        // ------------------------------------------------------------------ docx

        const long CONTENT_EMU = 9026L * 635L; // A4 width minus 1" margins, in EMU
        const int CONTENT_TWIPS = 9026;

        sealed class Ctx
        {
            public readonly StringBuilder Body = new StringBuilder();
            public readonly List<byte[]> Media = new List<byte[]>();
            public readonly List<string> MediaExt = new List<string>();
            public readonly List<int> OrderedLists = new List<int>();
            public int DrawingId = 1, CurrentOl;
            public Func<string, byte[]> Images;
        }

        static byte[] Docx(Dictionary<string, object> doc, Func<string, byte[]> images)
        {
            var c = new Ctx { Images = images };
            string title = Json.Str(doc, "title", "");
            if (title.Length > 0) c.Body.Append("<w:p><w:pPr><w:pStyle w:val=\"Title\"/></w:pPr>").Append(Run(title, false, false, false, false, null, null)).Append("</w:p>");
            var blocks = Json.A(doc, "blocks");
            string last = "";
            if (blocks != null) foreach (Dictionary<string, object> b in blocks) last = Block(b, c);
            if (last == "table" || c.Body.Length == 0) c.Body.Append("<w:p/>");

            string document = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\""
                + " xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
                + " xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\""
                + " xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\""
                + " xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><w:body>"
                + c.Body
                + "<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\" w:header=\"708\" w:footer=\"708\" w:gutter=\"0\"/></w:sectPr>"
                + "</w:body></w:document>";

            var rels = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rIdStyles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
                + "<Relationship Id=\"rIdNumbering\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/>");
            for (int k = 0; k < c.Media.Count; k++)
                rels.Append("<Relationship Id=\"rIdImg").Append(k + 1).Append("\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/image")
                    .Append(k + 1).Append('.').Append(c.MediaExt[k]).Append("\"/>");
            rels.Append("</Relationships>");

            var numbering = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:numbering xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
                + "<w:abstractNum w:abstractNumId=\"0\"><w:multiLevelType w:val=\"singleLevel\"/><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"bullet\"/><w:lvlText w:val=\"•\"/><w:lvlJc w:val=\"left\"/><w:pPr><w:ind w:left=\"720\" w:hanging=\"360\"/></w:pPr></w:lvl></w:abstractNum>"
                + "<w:abstractNum w:abstractNumId=\"1\"><w:multiLevelType w:val=\"singleLevel\"/><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"decimal\"/><w:lvlText w:val=\"%1.\"/><w:lvlJc w:val=\"left\"/><w:pPr><w:ind w:left=\"720\" w:hanging=\"360\"/></w:pPr></w:lvl></w:abstractNum>"
                + "<w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num>");
            foreach (int id in c.OrderedLists)
                numbering.Append("<w:num w:numId=\"").Append(id).Append("\"><w:abstractNumId w:val=\"1\"/><w:lvlOverride w:ilvl=\"0\"><w:startOverride w:val=\"1\"/></w:lvlOverride></w:num>");
            numbering.Append("</w:numbering>");

            var files = new List<KeyValuePair<string, byte[]>>
            {
                F("[Content_Types].xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                    + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                    + "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                    + "<Default Extension=\"jpeg\" ContentType=\"image/jpeg\"/><Default Extension=\"png\" ContentType=\"image/png\"/>"
                    + "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
                    + "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>"
                    + "<Override PartName=\"/word/numbering.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml\"/>"
                    + "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>"
                    + "</Types>"),
                F("_rels/.rels", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                    + "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
                    + "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>"
                    + "</Relationships>"),
                F("docProps/core.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">"
                    + "<dc:title>" + Esc(title) + "</dc:title><dc:creator>Private Notes</dc:creator></cp:coreProperties>"),
                F("word/document.xml", document),
                F("word/_rels/document.xml.rels", rels.ToString()),
                F("word/styles.xml", STYLES),
                F("word/numbering.xml", numbering.ToString())
            };
            for (int k = 0; k < c.Media.Count; k++) files.Add(new KeyValuePair<string, byte[]>("word/media/image" + (k + 1) + "." + c.MediaExt[k], c.Media[k]));
            return Zip(files);
        }

        static KeyValuePair<string, byte[]> F(string name, string xml) { return new KeyValuePair<string, byte[]>(name, Encoding.UTF8.GetBytes(xml)); }

        static string Block(Dictionary<string, object> b, Ctx c)
        {
            string type = Json.Str(b, "type", "p");
            if (type != "ol") c.CurrentOl = 0;
            var s = c.Body;
            switch (type)
            {
                case "h1": case "h2": case "h3":
                    s.Append("<w:p><w:pPr><w:pStyle w:val=\"Heading").Append(type[1]).Append("\"/></w:pPr>").Append(Runs(Json.A(b, "runs"), false, false)).Append("</w:p>");
                    break;
                case "ul":
                    s.Append("<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr>").Append(Runs(Json.A(b, "runs"), false, false)).Append("</w:p>");
                    break;
                case "ol":
                    if (c.CurrentOl == 0) { c.CurrentOl = 10 + c.OrderedLists.Count; c.OrderedLists.Add(c.CurrentOl); }
                    s.Append("<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"").Append(c.CurrentOl).Append("\"/></w:numPr></w:pPr>").Append(Runs(Json.A(b, "runs"), false, false)).Append("</w:p>");
                    break;
                case "todo":
                    {
                        bool chk = Json.Bool(b, "checked");
                        s.Append("<w:p><w:pPr><w:ind w:left=\"360\" w:hanging=\"360\"/></w:pPr>")
                         .Append("<w:r><w:rPr><w:rFonts w:ascii=\"Segoe UI Symbol\" w:hAnsi=\"Segoe UI Symbol\"/></w:rPr><w:t xml:space=\"preserve\">").Append(chk ? "☑" : "☐").Append(" </w:t></w:r>")
                         .Append(Runs(Json.A(b, "runs"), chk, chk)).Append("</w:p>");
                        break;
                    }
                case "quote":
                    s.Append("<w:p><w:pPr><w:pStyle w:val=\"Quote\"/></w:pPr>").Append(Runs(Json.A(b, "runs"), false, false)).Append("</w:p>");
                    break;
                case "hr":
                    s.Append("<w:p><w:pPr><w:pBdr><w:bottom w:val=\"single\" w:sz=\"6\" w:space=\"1\" w:color=\"BFBFBF\"/></w:pBdr></w:pPr></w:p>");
                    break;
                case "table": Table(Json.A(b, "rows"), c); break;
                case "img": Image(Json.O(b, "img"), c); break;
                default:
                    s.Append("<w:p>").Append(Runs(Json.A(b, "runs"), false, false)).Append("</w:p>");
                    break;
            }
            return type;
        }

        static void Table(object[] rows, Ctx c)
        {
            if (rows == null || rows.Length == 0) return;
            int cols = 1;
            foreach (object[] row in rows) cols = Math.Max(cols, row.Length);
            int w = CONTENT_TWIPS / cols;
            var s = c.Body;
            s.Append("<w:tbl><w:tblPr><w:tblW w:w=\"5000\" w:type=\"pct\"/><w:tblBorders>");
            foreach (var side in new[] { "top", "left", "bottom", "right", "insideH", "insideV" })
                s.Append("<w:").Append(side).Append(" w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"D9D9D6\"/>");
            s.Append("</w:tblBorders><w:tblLayout w:type=\"fixed\"/><w:tblCellMar><w:top w:w=\"60\" w:type=\"dxa\"/><w:left w:w=\"100\" w:type=\"dxa\"/><w:bottom w:w=\"60\" w:type=\"dxa\"/><w:right w:w=\"100\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr><w:tblGrid>");
            for (int k = 0; k < cols; k++) s.Append("<w:gridCol w:w=\"").Append(w).Append("\"/>");
            s.Append("</w:tblGrid>");
            for (int r = 0; r < rows.Length; r++)
            {
                var row = (object[])rows[r];
                bool header = r == 0;
                s.Append("<w:tr>");
                for (int k = 0; k < cols; k++)
                {
                    s.Append("<w:tc><w:tcPr><w:tcW w:w=\"").Append(w).Append("\" w:type=\"dxa\"/>");
                    if (header) s.Append("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F7F7F5\"/>");
                    s.Append("</w:tcPr><w:p>");
                    if (k < row.Length)
                    {
                        var cell = row[k] as Dictionary<string, object>;
                        s.Append(Runs(cell == null ? null : Json.A(cell, "runs"), false, header));
                    }
                    s.Append("</w:p></w:tc>");
                }
                s.Append("</w:tr>");
            }
            s.Append("</w:tbl>");
        }

        static void Image(Dictionary<string, object> img, Ctx c)
        {
            if (img == null) return;
            byte[] data;
            try { data = c.Images(Json.Str(img, "id")); } catch { data = null; }
            if (data == null || data.Length < 8) return;
            string ext = data[0] == 0x89 && data[1] == 'P' ? "png" : "jpeg";
            c.Media.Add(data); c.MediaExt.Add(ext);
            int n = c.Media.Count, id = c.DrawingId++;
            double pct = Math.Max(10, Math.Min(100, Json.Int(img, "w", 100))) / 100.0;
            int pw = Math.Max(1, Json.Int(img, "pw", 4)), ph = Math.Max(1, Json.Int(img, "ph", 3));
            long cx = (long)(CONTENT_EMU * pct), cy = cx * ph / pw;
            c.Body.Append("<w:p><w:r><w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"").Append(cx).Append("\" cy=\"").Append(cy).Append("\"/>")
             .Append("<wp:docPr id=\"").Append(id).Append("\" name=\"Picture ").Append(id).Append("\"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect=\"1\"/></wp:cNvGraphicFramePr>")
             .Append("<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic><pic:nvPicPr><pic:cNvPr id=\"").Append(id).Append("\" name=\"image").Append(n).Append('.').Append(ext).Append("\"/><pic:cNvPicPr/></pic:nvPicPr>")
             .Append("<pic:blipFill><a:blip r:embed=\"rIdImg").Append(n).Append("\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>")
             .Append("<pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"").Append(cx).Append("\" cy=\"").Append(cy).Append("\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>");
        }

        static string Runs(object[] runs, bool grey, bool forceBold)
        {
            if (runs == null) return "";
            var sb = new StringBuilder();
            foreach (Dictionary<string, object> r in runs)
            {
                string color = Hex(Json.Str(r, "c", ""));
                if (grey && color == null) color = "9B9A97";
                sb.Append(Run(Json.Str(r, "t", ""), forceBold || Json.Bool(r, "b"), Json.Bool(r, "i"), Json.Bool(r, "u"), Json.Bool(r, "s") || grey, color, Hex(Json.Str(r, "bg", ""))));
            }
            return sb.ToString();
        }

        static string Hex(string s)
        {
            if (s == null) return null;
            s = s.Replace("#", "");
            return Regex.IsMatch(s, "^[0-9a-fA-F]{6}\\z") ? s.ToUpperInvariant() : null;
        }

        static string Run(string text, bool b, bool i, bool u, bool s, string color, string bg)
        {
            if (text.Length == 0) return "";
            var rp = new StringBuilder();
            if (b) rp.Append("<w:b/>");
            if (i) rp.Append("<w:i/>");
            if (s) rp.Append("<w:strike/>");
            if (color != null) rp.Append("<w:color w:val=\"").Append(color).Append("\"/>");
            if (u) rp.Append("<w:u w:val=\"single\"/>");
            if (bg != null) rp.Append("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"").Append(bg).Append("\"/>");
            var o = new StringBuilder("<w:r>");
            if (rp.Length > 0) o.Append("<w:rPr>").Append(rp).Append("</w:rPr>");
            var chunk = new StringBuilder();
            foreach (char ch in text)
            {
                if (ch == '\n' || ch == '\t')
                {
                    if (chunk.Length > 0) { o.Append("<w:t xml:space=\"preserve\">").Append(Esc(chunk.ToString())).Append("</w:t>"); chunk.Clear(); }
                    o.Append(ch == '\n' ? "<w:br/>" : "<w:tab/>");
                }
                else chunk.Append(ch);
            }
            if (chunk.Length > 0) o.Append("<w:t xml:space=\"preserve\">").Append(Esc(chunk.ToString())).Append("</w:t>");
            return o.Append("</w:r>").ToString();
        }

        public static string Esc(string s)
        {
            var sb = new StringBuilder(s.Length + 16);
            foreach (char ch in s)
            {
                switch (ch)
                {
                    case '&': sb.Append("&amp;"); break;
                    case '<': sb.Append("&lt;"); break;
                    case '>': sb.Append("&gt;"); break;
                    case '"': sb.Append("&quot;"); break;
                    default:
                        if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') continue;
                        if (ch == 0xFFFE || ch == 0xFFFF) continue;
                        sb.Append(ch); break;
                }
            }
            return sb.ToString();
        }

        const string STYLES = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            + "<w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
            + "<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\" w:eastAsia=\"Calibri\" w:cs=\"Calibri\"/><w:sz w:val=\"22\"/><w:szCs w:val=\"22\"/><w:lang w:val=\"en-AU\"/></w:rPr></w:rPrDefault>"
            + "<w:pPrDefault><w:pPr><w:spacing w:after=\"120\" w:line=\"276\" w:lineRule=\"auto\"/></w:pPr></w:pPrDefault></w:docDefaults>"
            + "<w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/><w:qFormat/></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:spacing w:after=\"240\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"52\"/><w:szCs w:val=\"52\"/></w:rPr></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"360\" w:after=\"120\"/><w:outlineLvl w:val=\"0\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"36\"/><w:szCs w:val=\"36\"/></w:rPr></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"280\" w:after=\"80\"/><w:outlineLvl w:val=\"1\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"30\"/><w:szCs w:val=\"30\"/></w:rPr></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"Heading3\"><w:name w:val=\"heading 3\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before=\"200\" w:after=\"60\"/><w:outlineLvl w:val=\"2\"/></w:pPr><w:rPr><w:b/><w:sz w:val=\"26\"/><w:szCs w:val=\"26\"/></w:rPr></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"ListParagraph\"><w:name w:val=\"List Paragraph\"/><w:basedOn w:val=\"Normal\"/><w:qFormat/><w:pPr><w:spacing w:after=\"40\"/><w:ind w:left=\"720\"/></w:pPr></w:style>"
            + "<w:style w:type=\"paragraph\" w:styleId=\"Quote\"><w:name w:val=\"Quote\"/><w:basedOn w:val=\"Normal\"/><w:next w:val=\"Normal\"/><w:qFormat/><w:pPr><w:pBdr><w:left w:val=\"single\" w:sz=\"18\" w:space=\"8\" w:color=\"37352F\"/></w:pBdr><w:ind w:left=\"200\"/></w:pPr></w:style>"
            + "</w:styles>";
    }
}

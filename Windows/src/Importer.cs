using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace LocalNote
{
    /// <summary>
    /// Turns exported Samsung Notes files (Word .docx or Text .txt, optionally inside a .zip) into simple blocks
    /// the app understands. Port of the Android app's Importer.java; Java's whitespace rules are kept on purpose.
    /// </summary>
    static class Importer
    {
        public const int MAX_FILE_BYTES = 20 * 1024 * 1024;
        const int MAX_UNZIPPED_BYTES = 60 * 1024 * 1024, MAX_ZIP_ENTRIES = 2000, MAX_XML_DEPTH = 256, MAX_NAME = 255;
        const string W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
        const string JWS = "[ \\t\\n\\x0B\\f\\r]"; // Java's \s

        public sealed class Run
        {
            public string T; public bool B, I, U, S;
            public Run(string t) { T = t; }
            public bool SameStyle(Run o) { return B == o.B && I == o.I && U == o.U && S == o.S; }
        }

        public sealed class Block
        {
            public string Type = "p"; public bool Checked, TitleStyle;
            public readonly List<Run> Runs = new List<Run>();
            public string Text() { var sb = new StringBuilder(); foreach (var r in Runs) sb.Append(r.T); return sb.ToString(); }
            public bool Empty() { return JTrim(Text()).Length == 0; }
        }

        public sealed class Note { public string Title, Source; public bool HadImages; public List<Block> Blocks; }

        public sealed class Result
        {
            public readonly List<Note> Notes = new List<Note>();
            public readonly List<string> Skipped = new List<string>();
            public int ImagesSkipped;

            public string ToJson()
            {
                var sb = new StringBuilder("{\"notes\":[");
                for (int n = 0; n < Notes.Count; n++)
                {
                    var note = Notes[n];
                    if (n > 0) sb.Append(',');
                    sb.Append("{\"title\":").Append(Json.Quote(note.Title)).Append(",\"source\":").Append(Json.Quote(note.Source))
                      .Append(",\"images\":").Append(note.HadImages ? "true" : "false").Append(",\"blocks\":[");
                    for (int k = 0; k < note.Blocks.Count; k++)
                    {
                        var b = note.Blocks[k];
                        if (k > 0) sb.Append(',');
                        sb.Append("{\"type\":\"").Append(b.Type).Append("\",\"checked\":").Append(b.Checked ? "true" : "false").Append(",\"runs\":[");
                        for (int j = 0; j < b.Runs.Count; j++)
                        {
                            var r = b.Runs[j];
                            if (j > 0) sb.Append(',');
                            sb.Append("{\"t\":").Append(Json.Quote(r.T));
                            if (r.B) sb.Append(",\"b\":true");
                            if (r.I) sb.Append(",\"i\":true");
                            if (r.U) sb.Append(",\"u\":true");
                            if (r.S) sb.Append(",\"s\":true");
                            sb.Append('}');
                        }
                        sb.Append("]}");
                    }
                    sb.Append("]}");
                }
                sb.Append("],\"skipped\":[");
                for (int k = 0; k < Skipped.Count; k++) { if (k > 0) sb.Append(','); sb.Append(Json.Quote(Skipped[k])); }
                return sb.Append("]}").ToString();
            }
        }

        // Java String.trim() and Character.isWhitespace(), so imports match the Android app exactly.
        static string JTrim(string s)
        {
            int a = 0, b = s.Length;
            while (a < b && s[a] <= ' ') a++;
            while (b > a && s[b - 1] <= ' ') b--;
            return s.Substring(a, b - a);
        }
        static bool JWhite(char c)
        {
            if (c == ' ' || c == ' ' || c == ' ' || c == '\u0085') return false;
            return char.IsWhiteSpace(c) || (c >= '\u001C' && c <= '\u001F');
        }

        // ------------------------------------------------------------------ entry points

        public static void ParseFile(string name, byte[] data, Result r)
        {
            if (string.IsNullOrEmpty(name)) name = "file";
            string lower = name.ToLowerInvariant();
            try
            {
                if (data.Length > MAX_FILE_BYTES) { r.Skipped.Add(name + " — too large"); return; }
                if (lower.EndsWith(".sdocx") || lower.EndsWith(".sdoc") || lower.EndsWith(".snb") || lower.EndsWith(".spd"))
                {
                    r.Skipped.Add(name + " — Samsung's own format can't be read. Save it as a Word or Text file instead.");
                    return;
                }
                if (lower.EndsWith(".pdf") || lower.EndsWith(".pptx") || lower.EndsWith(".jpg") || lower.EndsWith(".png") || lower.EndsWith(".jpeg"))
                {
                    r.Skipped.Add(name + " — only Word (.docx) and Text (.txt) files can be imported");
                    return;
                }
                if (IsZip(data))
                {
                    var entries = Unzip(data);
                    if (entries.ContainsKey("word/document.xml"))
                    {
                        var n = new Note();
                        n.Blocks = ParseDocx(entries, n);
                        Finish(r, n, name, false);
                        return;
                    }
                    int before = r.Notes.Count + r.Skipped.Count;
                    foreach (var e in entries)
                    {
                        string en = e.Key, el = en.ToLowerInvariant();
                        if (el.StartsWith("__macosx/") || el.EndsWith("/")) continue;
                        if (el.EndsWith(".txt") || el.EndsWith(".docx") || el.EndsWith(".md") || el.EndsWith(".sdocx"))
                            ParseFile(en.Substring(en.LastIndexOf('/') + 1), e.Value, r);
                    }
                    if (r.Notes.Count + r.Skipped.Count == before) r.Skipped.Add(name + " — no Word or Text files inside");
                    return;
                }
                if (lower.EndsWith(".docx")) { r.Skipped.Add(name + " — damaged Word file"); return; }
                string text = Decode(data);
                if (text == null) { r.Skipped.Add(name + " — not a Word or Text file"); return; }
                var note = new Note();
                note.Blocks = ParseText(text);
                Finish(r, note, name, true);
            }
            catch (Exception) { r.Skipped.Add(name + " — couldn't be read"); }
        }

        public static void ParseSharedText(string subject, string text, Result r)
        {
            var n = new Note();
            n.Blocks = ParseText(text);
            Finish(r, n, subject ?? "", false);
        }

        // ------------------------------------------------------------------ titles & clean-up

        static readonly Regex DATE_SUFFIX = new Regex("[ _-]+([0-9]{6,8}[ _-]?[0-9]{4,6}|[0-9]{8,14}|[0-9]{4}-[0-9]{2}-[0-9]{2}[ _T-]?[0-9.:-]*)$");
        static readonly Regex GENERIC = new Regex("^(?:(samsung ?notes?|notes?|text|document|untitled|memo|new note|shared text)?[ _()-]*[0-9]*[ _()-]*)\\z", RegexOptions.IgnoreCase);

        static void Finish(Result r, Note n, string fileName, bool fromTextFile)
        {
            // Zip entry names can be 64 KB long, and the title regexes backtrack: a 60,000-character name hung the app (>90 s).
            if (fileName.Length > MAX_NAME) fileName = fileName.Substring(fileName.Length - MAX_NAME);
            string bse = fileName.Substring(fileName.LastIndexOf('/') + 1);
            int dot = bse.LastIndexOf('.');
            if (dot > 0 && bse.Length - dot <= 6) bse = bse.Substring(0, dot);
            bse = Regex.Replace(bse, JWS + "*\\([0-9]+\\)$", "");
            var m = DATE_SUFFIX.Match(bse);
            if (m.Success) bse = bse.Substring(0, m.Index);
            bse = JTrim(bse.Replace('_', ' '));
            bool generic = GENERIC.IsMatch(bse);

            Tidy(n.Blocks);
            Block first = n.Blocks.Count == 0 ? null : n.Blocks[0];
            string firstLine = first == null ? "" : JTrim(first.Text());
            string title;
            if (first != null && firstLine.Length <= 100 && !firstLine.Contains("\n")
                && (generic || string.Equals(firstLine, bse, StringComparison.OrdinalIgnoreCase) || first.TitleStyle))
            {
                title = firstLine;
                n.Blocks.RemoveAt(0);
                Tidy(n.Blocks);
            }
            else title = generic ? "" : bse;
            if (title.Length == 0 && n.Blocks.Count == 0)
            {
                r.Skipped.Add((fileName.Length == 0 ? "Shared text" : fileName) + " — no typed text (handwriting and images aren't imported)");
                return;
            }
            n.Title = title; n.Source = fileName;
            r.Notes.Add(n);
            if (n.HadImages) r.ImagesSkipped++;
        }

        /// <summary>Drops leading/trailing blank lines and squeezes runs of blank lines down to one.</summary>
        static void Tidy(List<Block> blocks)
        {
            while (blocks.Count > 0 && blocks[0].Empty() && blocks[0].Type == "p") blocks.RemoveAt(0);
            while (blocks.Count > 0 && blocks[blocks.Count - 1].Empty() && blocks[blocks.Count - 1].Type == "p") blocks.RemoveAt(blocks.Count - 1);
            for (int k = blocks.Count - 1; k > 0; k--)
                if (blocks[k].Empty() && blocks[k - 1].Empty() && blocks[k].Type == "p" && blocks[k - 1].Type == "p") blocks.RemoveAt(k);
            foreach (var b in blocks) if (b.Empty() && b.Type != "p" && b.Type != "todo") b.Type = "p";
        }

        // ------------------------------------------------------------------ text

        static readonly Regex HEADING = new Regex("^(#{1,3})" + JWS + "+");
        static readonly Regex TRAILING_WS = new Regex(JWS + "+$");

        public static List<Block> ParseText(string s)
        {
            var output = new List<Block>();
            foreach (var line in s.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                var b = new Block();
                b.Runs.Add(new Run(TRAILING_WS.Replace(line.Replace(' ', ' '), "")));
                string t = JTrim(b.Text());
                var h = HEADING.Match(t);
                if (h.Success) { b.Type = "h" + h.Groups[1].Length; b.Runs[0].T = t.Substring(h.Length); }
                else DetectMarkers(b);
                output.Add(b);
            }
            return output;
        }

        const string UNCHECKED = "☐□▢⬜❏❑◻◽";
        const string CHECKED = "☑☒✅✓✔■⬛◼◾";
        static readonly Regex NUMBERED = new Regex("^[0-9]{1,3}[.)]" + JWS + "+");

        /// <summary>Recognises checkbox glyphs, bullets and numbering at the start of a line.</summary>
        static void DetectMarkers(Block b)
        {
            string raw = b.Text();
            int lead = 0;
            while (lead < raw.Length && JWhite(raw[lead])) lead++;
            string t = raw.Substring(lead);
            if (t.Length == 0) return;
            char c = t[0];
            int cut = -1;
            if (UNCHECKED.IndexOf(c) >= 0) { b.Type = "todo"; b.Checked = false; cut = 1; }
            else if (CHECKED.IndexOf(c) >= 0) { b.Type = "todo"; b.Checked = true; cut = 1; }
            else if (t.StartsWith("[ ]") || t.StartsWith("[]")) { b.Type = "todo"; cut = t.StartsWith("[]") ? 2 : 3; }
            else if (t.StartsWith("[x]") || t.StartsWith("[X]")) { b.Type = "todo"; b.Checked = true; cut = 3; }
            else if (t.Length > 1 && "•◦▪‣⁃·-*–".IndexOf(c) >= 0 && JWhite(t[1])) { b.Type = "ul"; cut = 1; }
            else { var m = NUMBERED.Match(t); if (m.Success) { b.Type = "ol"; cut = m.Length; } }
            if (cut < 0) return;
            int remove = lead + cut;
            while (remove < raw.Length && JWhite(raw[remove])) remove++;
            RemovePrefix(b, remove);
        }

        static void RemovePrefix(Block b, int n)
        {
            while (n > 0 && b.Runs.Count > 0)
            {
                var r = b.Runs[0];
                if (r.T.Length <= n) { n -= r.T.Length; b.Runs.RemoveAt(0); }
                else { r.T = r.T.Substring(n); n = 0; }
            }
        }

        static string Decode(byte[] d)
        {
            if (d.Length >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) return Encoding.UTF8.GetString(d, 3, d.Length - 3);
            if (d.Length >= 2 && d[0] == 0xFF && d[1] == 0xFE) return Encoding.Unicode.GetString(d, 2, d.Length - 2);
            if (d.Length >= 2 && d[0] == 0xFE && d[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(d, 2, d.Length - 2);
            for (int k = 0; k < Math.Min(d.Length, 8192); k++) if (d[k] == 0) return null; // binary
            try { return new UTF8Encoding(false, true).GetString(d); }
            catch (DecoderFallbackException) { return Encoding.GetEncoding(28591).GetString(d); }
        }

        // ------------------------------------------------------------------ zip

        static bool IsZip(byte[] d) { return d.Length > 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4; }

        static Dictionary<string, byte[]> Unzip(byte[] data)
        {
            var output = new Dictionary<string, byte[]>();
            long total = 0; int count = 0;
            using (var z = new ZipArchive(new MemoryStream(data), ZipArchiveMode.Read))
            {
                var buf = new byte[16384];
                foreach (var e in z.Entries)
                {
                    if (++count > MAX_ZIP_ENTRIES) throw new IOException("too many entries");
                    if (e.FullName.EndsWith("/")) continue;
                    var bo = new MemoryStream();
                    using (var s = e.Open())
                    {
                        int n;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0)
                        {
                            total += n;
                            if (total > MAX_UNZIPPED_BYTES || bo.Length > MAX_FILE_BYTES) throw new IOException("too big");
                            bo.Write(buf, 0, n);
                        }
                    }
                    output[e.FullName] = bo.ToArray();
                }
            }
            return output;
        }

        // ------------------------------------------------------------------ docx

        static XmlDocument Xml(byte[] data)
        {
            string head = Encoding.GetEncoding(28591).GetString(data, 0, Math.Min(data.Length, 2048));
            if (head.Contains("<!DOCTYPE") || head.Contains("<!ENTITY")) throw new IOException("DTD not allowed");
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            // Walk() and Collect() recurse per element level, and a stack overflow kills the app (.NET can't catch it):
            // a few-KB crafted .docx with 100,000 nested tags did. Real Word files nest a few dozen levels at most.
            using (var r = XmlReader.Create(new MemoryStream(data), settings)) while (r.Read()) if (r.Depth > MAX_XML_DEPTH) throw new IOException("nested too deeply");
            var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
            using (var r = XmlReader.Create(new MemoryStream(data), settings))
                doc.Load(r);
            return doc;
        }

        static bool IsW(XmlNode n, string local) { return n is XmlElement && n.LocalName == local && n.NamespaceURI == W; }

        static XmlElement Child(XmlElement parent, string local)
        {
            if (parent == null) return null;
            for (var c = parent.FirstChild; c != null; c = c.NextSibling) if (IsW(c, local)) return (XmlElement)c;
            return null;
        }

        static string Val(XmlElement e)
        {
            if (e == null) return null;
            string v = e.GetAttribute("val", W);
            return string.IsNullOrEmpty(v) ? null : v;
        }

        static bool On(XmlElement e)
        {
            if (e == null) return false;
            string v = Val(e);
            return v == null || !(v == "0" || v == "false" || v == "none" || v == "off");
        }

        sealed class DocCtx
        {
            public readonly Dictionary<string, string> StyleName = new Dictionary<string, string>(), StyleNum = new Dictionary<string, string>(), NumFmt = new Dictionary<string, string>();
            public Note Note;
        }

        static List<Block> ParseDocx(Dictionary<string, byte[]> z, Note note)
        {
            var ctx = new DocCtx { Note = note };
            if (z.ContainsKey("word/styles.xml"))
            {
                foreach (XmlElement s in Xml(z["word/styles.xml"]).GetElementsByTagName("style", W))
                {
                    string id = s.GetAttribute("styleId", W);
                    string name = Val(Child(s, "name"));
                    ctx.StyleName[id] = name ?? id;
                    string num = Val(Child(Child(Child(s, "pPr"), "numPr"), "numId"));
                    if (num != null) ctx.StyleNum[id] = num;
                }
            }
            if (z.ContainsKey("word/numbering.xml"))
            {
                var nd = Xml(z["word/numbering.xml"]);
                var abs = new Dictionary<string, Dictionary<string, string>>();
                foreach (XmlElement a in nd.GetElementsByTagName("abstractNum", W))
                {
                    var levels = new Dictionary<string, string>();
                    for (var c = a.FirstChild; c != null; c = c.NextSibling)
                        if (IsW(c, "lvl")) levels[((XmlElement)c).GetAttribute("ilvl", W)] = Val(Child((XmlElement)c, "numFmt"));
                    abs[a.GetAttribute("abstractNumId", W)] = levels;
                }
                foreach (XmlElement n in nd.GetElementsByTagName("num", W))
                {
                    Dictionary<string, string> levels;
                    string absId = Val(Child(n, "abstractNumId"));
                    if (absId == null || !abs.TryGetValue(absId, out levels)) continue;
                    foreach (var e in levels) ctx.NumFmt[n.GetAttribute("numId", W) + ":" + e.Key] = e.Value;
                }
            }
            var doc = Xml(z["word/document.xml"]);
            var bodies = doc.GetElementsByTagName("body", W);
            var output = new List<Block>();
            if (bodies.Count > 0) Walk((XmlElement)bodies[0], output, ctx);
            return output;
        }

        static void Walk(XmlElement e, List<Block> output, DocCtx ctx)
        {
            for (var c = e.FirstChild; c != null; c = c.NextSibling)
            {
                if (!(c is XmlElement)) continue;
                if (IsW(c, "p")) output.Add(Paragraph((XmlElement)c, ctx));
                else if (IsW(c, "sectPr") || IsW(c, "del")) continue;
                else Walk((XmlElement)c, output, ctx); // tables, content controls, etc.
            }
        }

        static readonly Regex HEADING_3_9 = new Regex("^heading[3-9]\\z");

        static Block Paragraph(XmlElement p, DocCtx ctx)
        {
            var b = new Block();
            var pPr = Child(p, "pPr");
            string styleId = Val(Child(pPr, "pStyle"));
            string style = styleId == null ? "" : ctx.StyleName.ContainsKey(styleId) ? ctx.StyleName[styleId] : styleId;
            string s = style.ToLowerInvariant().Replace(" ", "");
            var numPr = Child(pPr, "numPr");
            string numId = Val(Child(numPr, "numId"));
            string ilvl = Val(Child(numPr, "ilvl"));
            if (numId == null && styleId != null && ctx.StyleNum.ContainsKey(styleId)) numId = ctx.StyleNum[styleId];
            if (ilvl == null) ilvl = "0";

            if (s == "title") { b.Type = "h1"; b.TitleStyle = true; }
            else if (s == "heading1") b.Type = "h1";
            else if (s == "heading2" || s == "subtitle") b.Type = "h2";
            else if (HEADING_3_9.IsMatch(s)) b.Type = "h3";
            else if (s.Contains("quote")) b.Type = "quote";
            else if (numId != null && numId != "0")
            {
                string fmt; ctx.NumFmt.TryGetValue(numId + ":" + ilvl, out fmt);
                if (fmt != "none") b.Type = (fmt == null || fmt == "bullet") ? "ul" : "ol";
            }
            else if (s.Contains("listbullet")) b.Type = "ul";
            else if (s.Contains("listnumber")) b.Type = "ol";

            Collect(p, b, ctx);

            for (int k = b.Runs.Count - 1; k > 0; k--)
            {
                Run a = b.Runs[k - 1], r = b.Runs[k];
                if (a.SameStyle(r)) { a.T += r.T; b.Runs.RemoveAt(k); }
            }
            foreach (var r in b.Runs) if (JTrim(r.T).Length == 0) { r.B = r.I = r.U = r.S = false; }

            var boxes = p.GetElementsByTagName("checkbox", "*");
            if (boxes.Count > 0)
            {
                b.Type = "todo";
                var checkedEls = ((XmlElement)boxes[0]).GetElementsByTagName("checked", "*");
                if (checkedEls.Count > 0)
                {
                    var ce = (XmlElement)checkedEls[0];
                    string v = ce.GetAttribute("val", ce.NamespaceURI);
                    b.Checked = v == "1" || v == "true";
                }
                string t = b.Text();
                int lead = 0;
                while (lead < t.Length && (JWhite(t[lead]) || UNCHECKED.IndexOf(t[lead]) >= 0 || CHECKED.IndexOf(t[lead]) >= 0)) lead++;
                RemovePrefix(b, lead);
            }
            else if (b.Type == "p") DetectMarkers(b);
            return b;
        }

        static void Collect(XmlElement e, Block b, DocCtx ctx)
        {
            for (var c = e.FirstChild; c != null; c = c.NextSibling)
            {
                if (!(c is XmlElement)) continue;
                if (IsW(c, "r")) RunOf((XmlElement)c, b, ctx);
                else if (IsW(c, "pPr") || IsW(c, "del") || IsW(c, "rPr")) continue;
                else if (IsW(c, "hyperlink") || IsW(c, "ins") || IsW(c, "smartTag") || IsW(c, "sdt") || IsW(c, "sdtContent")
                    || IsW(c, "fldSimple") || IsW(c, "customXml") || IsW(c, "dir") || IsW(c, "bdo")) Collect((XmlElement)c, b, ctx);
            }
        }

        static void RunOf(XmlElement r, Block b, DocCtx ctx)
        {
            var rPr = Child(r, "rPr");
            bool bold = On(Child(rPr, "b")), italic = On(Child(rPr, "i"));
            var uEl = Child(rPr, "u");
            bool under = uEl != null && On(uEl);
            bool strike = On(Child(rPr, "strike")) || On(Child(rPr, "dstrike"));
            var sb = new StringBuilder();
            for (var c = r.FirstChild; c != null; c = c.NextSibling)
            {
                if (!(c is XmlElement)) continue;
                if (IsW(c, "t")) sb.Append(c.InnerText);
                else if (IsW(c, "tab")) sb.Append('\t');
                else if (IsW(c, "br") || IsW(c, "cr")) sb.Append('\n');
                else if (IsW(c, "noBreakHyphen")) sb.Append('-');
                else if (IsW(c, "sym"))
                {
                    string ch = ((XmlElement)c).GetAttribute("char", W).ToUpperInvariant();
                    if (ch.EndsWith("A8") || ch.EndsWith("6F") || ch.EndsWith("A3") || ch.EndsWith("71")) sb.Append('☐');
                    else if (ch.EndsWith("FE") || ch.EndsWith("FD") || ch.EndsWith("78") || ch.EndsWith("FC")) sb.Append('☑');
                }
                else if (IsW(c, "drawing") || IsW(c, "pict") || c.LocalName == "object") ctx.Note.HadImages = true;
            }
            if (sb.Length == 0) return;
            b.Runs.Add(new Run(sb.ToString()) { B = bold, I = italic, U = under, S = strike });
        }
    }
}

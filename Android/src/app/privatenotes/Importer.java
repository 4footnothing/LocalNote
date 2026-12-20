package app.privatenotes;

import org.json.JSONObject;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

/**
 * Turns exported Samsung Notes files (Word .docx or Text .txt, optionally inside a .zip)
 * into simple blocks the app understands. Pure Java so it can be tested off-device.
 */
final class Importer {
    static final int MAX_FILE_BYTES = 20 * 1024 * 1024;
    private static final int MAX_UNZIPPED_BYTES = 60 * 1024 * 1024;
    private static final int MAX_ZIP_ENTRIES = 2000;
    private static final String W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

    static final class Run {
        String t; boolean b, i, u, s;
        Run(String t) { this.t = t; }
        boolean sameStyle(Run o) { return b == o.b && i == o.i && u == o.u && s == o.s; }
    }

    static final class Block {
        String type = "p"; boolean checked; boolean titleStyle;
        final List<Run> runs = new ArrayList<>();
        String text() { StringBuilder sb = new StringBuilder(); for (Run r : runs) sb.append(r.t); return sb.toString(); }
        boolean empty() { return text().trim().isEmpty(); }
    }

    static final class Note {
        String title; String source; boolean hadImages; List<Block> blocks;
    }

    static final class Result {
        final List<Note> notes = new ArrayList<>();
        final List<String> skipped = new ArrayList<>();
        int imagesSkipped;

        String toJson() {
            StringBuilder sb = new StringBuilder("{\"notes\":[");
            for (int n = 0; n < notes.size(); n++) {
                Note note = notes.get(n);
                if (n > 0) sb.append(',');
                sb.append("{\"title\":").append(JSONObject.quote(note.title))
                  .append(",\"source\":").append(JSONObject.quote(note.source))
                  .append(",\"images\":").append(note.hadImages)
                  .append(",\"blocks\":[");
                for (int k = 0; k < note.blocks.size(); k++) {
                    Block b = note.blocks.get(k);
                    if (k > 0) sb.append(',');
                    sb.append("{\"type\":\"").append(b.type).append("\",\"checked\":").append(b.checked).append(",\"runs\":[");
                    for (int j = 0; j < b.runs.size(); j++) {
                        Run r = b.runs.get(j);
                        if (j > 0) sb.append(',');
                        sb.append("{\"t\":").append(JSONObject.quote(r.t));
                        if (r.b) sb.append(",\"b\":true");
                        if (r.i) sb.append(",\"i\":true");
                        if (r.u) sb.append(",\"u\":true");
                        if (r.s) sb.append(",\"s\":true");
                        sb.append('}');
                    }
                    sb.append("]}");
                }
                sb.append("]}");
            }
            sb.append("],\"skipped\":[");
            for (int k = 0; k < skipped.size(); k++) {
                if (k > 0) sb.append(',');
                sb.append(JSONObject.quote(skipped.get(k)));
            }
            sb.append("]}");
            return sb.toString();
        }
    }

    // ------------------------------------------------------------------ entry points

    static void parseFile(String name, byte[] data, Result r) {
        if (name == null || name.isEmpty()) name = "file";
        String lower = name.toLowerCase(Locale.ROOT);
        try {
            if (data.length > MAX_FILE_BYTES) { r.skipped.add(name + " — too large"); return; }
            if (lower.endsWith(".sdocx") || lower.endsWith(".sdoc") || lower.endsWith(".snb") || lower.endsWith(".spd")) {
                r.skipped.add(name + " — Samsung's own format can't be read. Save it as a Word or Text file instead.");
                return;
            }
            if (lower.endsWith(".pdf") || lower.endsWith(".pptx") || lower.endsWith(".jpg") || lower.endsWith(".png") || lower.endsWith(".jpeg")) {
                r.skipped.add(name + " — only Word (.docx) and Text (.txt) files can be imported");
                return;
            }
            if (isZip(data)) {
                Map<String, byte[]> entries = unzip(data);
                if (entries.containsKey("word/document.xml")) {
                    Note n = new Note();
                    n.blocks = parseDocx(entries, n);
                    finish(r, n, name, false);
                    return;
                }
                int before = r.notes.size() + r.skipped.size();
                for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                    String en = e.getKey(), el = en.toLowerCase(Locale.ROOT);
                    if (el.startsWith("__macosx/") || el.endsWith("/")) continue;
                    if (el.endsWith(".txt") || el.endsWith(".docx") || el.endsWith(".md") || el.endsWith(".sdocx")) {
                        parseFile(en.substring(en.lastIndexOf('/') + 1), e.getValue(), r);
                    }
                }
                if (r.notes.size() + r.skipped.size() == before) r.skipped.add(name + " — no Word or Text files inside");
                return;
            }
            if (lower.endsWith(".docx")) { r.skipped.add(name + " — damaged Word file"); return; }
            String text = decode(data);
            if (text == null) { r.skipped.add(name + " — not a Word or Text file"); return; }
            Note n = new Note();
            n.blocks = parseText(text);
            finish(r, n, name, true);
        } catch (Exception e) {
            r.skipped.add(name + " — couldn't be read");
        }
    }

    static void parseSharedText(String subject, String text, Result r) {
        Note n = new Note();
        n.blocks = parseText(text);
        finish(r, n, subject == null ? "" : subject, false);
    }

    // ------------------------------------------------------------------ titles & clean-up

    private static final Pattern DATE_SUFFIX = Pattern.compile(
            "[ _-]+(\\d{6,8}[ _-]?\\d{4,6}|\\d{8,14}|\\d{4}-\\d{2}-\\d{2}[ _T-]?[\\d.:-]*)$");
    private static final Pattern GENERIC = Pattern.compile(
            "(?i)^(samsung ?notes?|notes?|text|document|untitled|memo|new note|shared text)?[ _()-]*\\d*[ _()-]*$");

    private static void finish(Result r, Note n, String fileName, boolean fromTextFile) {
        String base = fileName.substring(fileName.lastIndexOf('/') + 1);
        int dot = base.lastIndexOf('.');
        if (dot > 0 && base.length() - dot <= 6) base = base.substring(0, dot);
        base = base.replaceAll("\\s*\\(\\d+\\)$", "");
        Matcher m = DATE_SUFFIX.matcher(base);
        if (m.find()) base = base.substring(0, m.start());
        base = base.replace('_', ' ').trim();
        boolean generic = GENERIC.matcher(base).matches();

        tidy(n.blocks);
        Block first = n.blocks.isEmpty() ? null : n.blocks.get(0);
        String firstLine = first == null ? "" : first.text().trim();
        String title;
        if (first != null && firstLine.length() <= 100 && !firstLine.contains("\n")
                && (generic || firstLine.equalsIgnoreCase(base) || first.titleStyle)) {
            title = firstLine;
            n.blocks.remove(0);
            tidy(n.blocks);
        } else {
            title = generic ? "" : base;
        }
        if (title.isEmpty() && n.blocks.isEmpty()) {
            r.skipped.add((fileName.isEmpty() ? "Shared text" : fileName) + " — no typed text (handwriting and images aren't imported)");
            return;
        }
        n.title = title;
        n.source = fileName;
        r.notes.add(n);
        if (n.hadImages) r.imagesSkipped++;
    }

    /** Drops leading/trailing blank lines and squeezes runs of blank lines down to one. */
    private static void tidy(List<Block> blocks) {
        while (!blocks.isEmpty() && blocks.get(0).empty() && blocks.get(0).type.equals("p")) blocks.remove(0);
        while (!blocks.isEmpty() && blocks.get(blocks.size() - 1).empty() && blocks.get(blocks.size() - 1).type.equals("p")) blocks.remove(blocks.size() - 1);
        for (int k = blocks.size() - 1; k > 0; k--) {
            if (blocks.get(k).empty() && blocks.get(k - 1).empty() && blocks.get(k).type.equals("p") && blocks.get(k - 1).type.equals("p")) blocks.remove(k);
        }
        for (Block b : blocks) if (b.empty() && !b.type.equals("p") && !b.type.equals("todo")) b.type = "p";
    }

    // ------------------------------------------------------------------ text

    static List<Block> parseText(String s) {
        List<Block> out = new ArrayList<>();
        String[] lines = s.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        for (String line : lines) {
            Block b = new Block();
            b.runs.add(new Run(line.replace(' ', ' ').replaceAll("\\s+$", "")));
            String t = b.text().trim();
            Matcher h = Pattern.compile("^(#{1,3})\\s+").matcher(t);
            if (h.find()) {
                b.type = "h" + h.group(1).length();
                b.runs.get(0).t = t.substring(h.end());
            } else {
                detectMarkers(b);
            }
            out.add(b);
        }
        return out;
    }

    private static final String UNCHECKED = "☐□▢⬜❏❑◻◽";
    private static final String CHECKED = "☑☒✅✓✔■⬛◼◾";
    private static final Pattern NUMBERED = Pattern.compile("^\\d{1,3}[.)]\\s+");

    /** Recognises checkbox glyphs, bullets and numbering at the start of a line. */
    private static void detectMarkers(Block b) {
        String raw = b.text();
        int lead = 0;
        while (lead < raw.length() && Character.isWhitespace(raw.charAt(lead))) lead++;
        String t = raw.substring(lead);
        if (t.isEmpty()) return;
        char c = t.charAt(0);
        int cut = -1;
        if (UNCHECKED.indexOf(c) >= 0) { b.type = "todo"; b.checked = false; cut = 1; }
        else if (CHECKED.indexOf(c) >= 0) { b.type = "todo"; b.checked = true; cut = 1; }
        else if (t.startsWith("[ ]") || t.startsWith("[]")) { b.type = "todo"; cut = t.startsWith("[]") ? 2 : 3; }
        else if (t.startsWith("[x]") || t.startsWith("[X]")) { b.type = "todo"; b.checked = true; cut = 3; }
        else if (t.length() > 1 && "•◦▪‣⁃·-*–".indexOf(c) >= 0 && Character.isWhitespace(t.charAt(1))) { b.type = "ul"; cut = 1; }
        else {
            Matcher m = NUMBERED.matcher(t);
            if (m.find()) { b.type = "ol"; cut = m.end(); }
        }
        if (cut < 0) return;
        int remove = lead + cut;
        while (remove < raw.length() && Character.isWhitespace(raw.charAt(remove))) remove++;
        removePrefix(b, remove);
    }

    private static void removePrefix(Block b, int n) {
        while (n > 0 && !b.runs.isEmpty()) {
            Run r = b.runs.get(0);
            if (r.t.length() <= n) { n -= r.t.length(); b.runs.remove(0); }
            else { r.t = r.t.substring(n); n = 0; }
        }
    }

    private static String decode(byte[] d) {
        if (d.length >= 3 && (d[0] & 0xff) == 0xEF && (d[1] & 0xff) == 0xBB && (d[2] & 0xff) == 0xBF)
            return new String(d, 3, d.length - 3, StandardCharsets.UTF_8);
        if (d.length >= 2 && (d[0] & 0xff) == 0xFF && (d[1] & 0xff) == 0xFE)
            return new String(d, 2, d.length - 2, StandardCharsets.UTF_16LE);
        if (d.length >= 2 && (d[0] & 0xff) == 0xFE && (d[1] & 0xff) == 0xFF)
            return new String(d, 2, d.length - 2, StandardCharsets.UTF_16BE);
        for (int k = 0; k < Math.min(d.length, 8192); k++) if (d[k] == 0) return null; // binary
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(d)).toString();
        } catch (CharacterCodingException e) {
            return new String(d, StandardCharsets.ISO_8859_1);
        }
    }

    // ------------------------------------------------------------------ zip

    private static boolean isZip(byte[] d) {
        return d.length > 4 && d[0] == 'P' && d[1] == 'K' && d[2] == 3 && d[3] == 4;
    }

    private static Map<String, byte[]> unzip(byte[] data) throws IOException {
        Map<String, byte[]> out = new HashMap<>();
        long total = 0;
        int count = 0;
        ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(data));
        try {
            ZipEntry e;
            byte[] buf = new byte[16384];
            while ((e = zin.getNextEntry()) != null) {
                if (++count > MAX_ZIP_ENTRIES) throw new IOException("too many entries");
                if (e.isDirectory()) continue;
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                int n;
                while ((n = zin.read(buf)) > 0) {
                    total += n;
                    if (total > MAX_UNZIPPED_BYTES || bo.size() > MAX_FILE_BYTES) throw new IOException("too big");
                    bo.write(buf, 0, n);
                }
                out.put(e.getName(), bo.toByteArray());
            }
        } finally {
            zin.close();
        }
        return out;
    }

    // ------------------------------------------------------------------ docx

    private static Document xml(byte[] data) throws Exception {
        String head = new String(data, 0, Math.min(data.length, 2048), StandardCharsets.ISO_8859_1);
        if (head.contains("<!DOCTYPE") || head.contains("<!ENTITY")) throw new IOException("DTD not allowed");
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        try { f.setExpandEntityReferences(false); } catch (Exception ignored) { }
        DocumentBuilder b = f.newDocumentBuilder();
        return b.parse(new ByteArrayInputStream(data));
    }

    private static boolean isW(Node n, String local) {
        return n instanceof Element && local.equals(n.getLocalName()) && W.equals(n.getNamespaceURI());
    }

    private static Element child(Element parent, String local) {
        if (parent == null) return null;
        for (Node c = parent.getFirstChild(); c != null; c = c.getNextSibling()) if (isW(c, local)) return (Element) c;
        return null;
    }

    private static String val(Element e) {
        if (e == null) return null;
        String v = e.getAttributeNS(W, "val");
        return v == null || v.isEmpty() ? null : v;
    }

    private static boolean on(Element e) {
        if (e == null) return false;
        String v = val(e);
        return v == null || !(v.equals("0") || v.equals("false") || v.equals("none") || v.equals("off"));
    }

    private static final class DocCtx {
        final Map<String, String> styleName = new HashMap<>();
        final Map<String, String> styleNum = new HashMap<>();
        final Map<String, String> numFmt = new HashMap<>(); // "numId:ilvl" -> format
        Note note;
    }

    static List<Block> parseDocx(Map<String, byte[]> z, Note note) throws Exception {
        DocCtx ctx = new DocCtx();
        ctx.note = note;
        if (z.containsKey("word/styles.xml")) {
            NodeList styles = xml(z.get("word/styles.xml")).getElementsByTagNameNS(W, "style");
            for (int k = 0; k < styles.getLength(); k++) {
                Element s = (Element) styles.item(k);
                String id = s.getAttributeNS(W, "styleId");
                String name = val(child(s, "name"));
                if (id != null) {
                    ctx.styleName.put(id, name == null ? id : name);
                    String num = val(child(child(child(s, "pPr"), "numPr"), "numId"));
                    if (num != null) ctx.styleNum.put(id, num);
                }
            }
        }
        if (z.containsKey("word/numbering.xml")) {
            Document nd = xml(z.get("word/numbering.xml"));
            Map<String, Map<String, String>> abs = new HashMap<>();
            NodeList an = nd.getElementsByTagNameNS(W, "abstractNum");
            for (int k = 0; k < an.getLength(); k++) {
                Element a = (Element) an.item(k);
                Map<String, String> levels = new HashMap<>();
                for (Node c = a.getFirstChild(); c != null; c = c.getNextSibling()) {
                    if (isW(c, "lvl")) levels.put(((Element) c).getAttributeNS(W, "ilvl"), val(child((Element) c, "numFmt")));
                }
                abs.put(a.getAttributeNS(W, "abstractNumId"), levels);
            }
            NodeList nums = nd.getElementsByTagNameNS(W, "num");
            for (int k = 0; k < nums.getLength(); k++) {
                Element n = (Element) nums.item(k);
                Map<String, String> levels = abs.get(val(child(n, "abstractNumId")));
                if (levels == null) continue;
                for (Map.Entry<String, String> e : levels.entrySet()) ctx.numFmt.put(n.getAttributeNS(W, "numId") + ":" + e.getKey(), e.getValue());
            }
        }
        Document doc = xml(z.get("word/document.xml"));
        NodeList bodies = doc.getElementsByTagNameNS(W, "body");
        List<Block> out = new ArrayList<>();
        if (bodies.getLength() > 0) walk((Element) bodies.item(0), out, ctx);
        return out;
    }

    private static void walk(Element e, List<Block> out, DocCtx ctx) {
        for (Node c = e.getFirstChild(); c != null; c = c.getNextSibling()) {
            if (!(c instanceof Element)) continue;
            if (isW(c, "p")) out.add(paragraph((Element) c, ctx));
            else if (isW(c, "sectPr") || isW(c, "del")) continue;
            else walk((Element) c, out, ctx); // tables, content controls, etc.
        }
    }

    private static Block paragraph(Element p, DocCtx ctx) {
        Block b = new Block();
        Element pPr = child(p, "pPr");
        String styleId = val(child(pPr, "pStyle"));
        String style = styleId == null ? "" : ctx.styleName.containsKey(styleId) ? ctx.styleName.get(styleId) : styleId;
        String s = style.toLowerCase(Locale.ROOT).replace(" ", "");
        Element numPr = child(pPr, "numPr");
        String numId = val(child(numPr, "numId"));
        String ilvl = val(child(numPr, "ilvl"));
        if (numId == null && styleId != null) numId = ctx.styleNum.get(styleId);
        if (ilvl == null) ilvl = "0";

        if (s.equals("title")) { b.type = "h1"; b.titleStyle = true; }
        else if (s.equals("heading1")) b.type = "h1";
        else if (s.equals("heading2") || s.equals("subtitle")) b.type = "h2";
        else if (s.matches("heading[3-9]")) b.type = "h3";
        else if (s.contains("quote")) b.type = "quote";
        else if (numId != null && !numId.equals("0")) {
            String fmt = ctx.numFmt.get(numId + ":" + ilvl);
            if (!"none".equals(fmt)) b.type = (fmt == null || fmt.equals("bullet")) ? "ul" : "ol";
        } else if (s.contains("listbullet")) b.type = "ul";
        else if (s.contains("listnumber")) b.type = "ol";

        collect(p, b, ctx);

        // merge neighbouring runs with the same formatting
        for (int k = b.runs.size() - 1; k > 0; k--) {
            Run a = b.runs.get(k - 1), r = b.runs.get(k);
            if (a.sameStyle(r)) { a.t += r.t; b.runs.remove(k); }
        }
        for (Run r : b.runs) if (r.t.trim().isEmpty()) { r.b = r.i = r.u = r.s = false; }

        // checkbox content controls (Word's ☐ / ☒ controls)
        NodeList boxes = p.getElementsByTagNameNS("*", "checkbox");
        if (boxes.getLength() > 0) {
            b.type = "todo";
            NodeList checked = ((Element) boxes.item(0)).getElementsByTagNameNS("*", "checked");
            if (checked.getLength() > 0) {
                String v = ((Element) checked.item(0)).getAttributeNS(((Element) checked.item(0)).getNamespaceURI(), "val");
                b.checked = "1".equals(v) || "true".equals(v);
            }
            String t = b.text();
            int lead = 0;
            while (lead < t.length() && (Character.isWhitespace(t.charAt(lead)) || UNCHECKED.indexOf(t.charAt(lead)) >= 0 || CHECKED.indexOf(t.charAt(lead)) >= 0)) lead++;
            removePrefix(b, lead);
        } else if (b.type.equals("p")) {
            detectMarkers(b);
        }
        return b;
    }

    private static void collect(Element e, Block b, DocCtx ctx) {
        for (Node c = e.getFirstChild(); c != null; c = c.getNextSibling()) {
            if (!(c instanceof Element)) continue;
            if (isW(c, "r")) run((Element) c, b, ctx);
            else if (isW(c, "pPr") || isW(c, "del") || isW(c, "rPr")) continue;
            else if (isW(c, "hyperlink") || isW(c, "ins") || isW(c, "smartTag") || isW(c, "sdt") || isW(c, "sdtContent")
                    || isW(c, "fldSimple") || isW(c, "customXml") || isW(c, "dir") || isW(c, "bdo")) collect((Element) c, b, ctx);
        }
    }

    private static void run(Element r, Block b, DocCtx ctx) {
        Element rPr = child(r, "rPr");
        boolean bold = on(child(rPr, "b")), italic = on(child(rPr, "i"));
        Element uEl = child(rPr, "u");
        boolean under = uEl != null && on(uEl);
        boolean strike = on(child(rPr, "strike")) || on(child(rPr, "dstrike"));
        StringBuilder sb = new StringBuilder();
        for (Node c = r.getFirstChild(); c != null; c = c.getNextSibling()) {
            if (!(c instanceof Element)) continue;
            if (isW(c, "t")) sb.append(c.getTextContent());
            else if (isW(c, "tab")) sb.append('\t');
            else if (isW(c, "br") || isW(c, "cr")) sb.append('\n');
            else if (isW(c, "noBreakHyphen")) sb.append('-');
            else if (isW(c, "sym")) {
                String ch = ((Element) c).getAttributeNS(W, "char").toUpperCase(Locale.ROOT);
                if (ch.endsWith("A8") || ch.endsWith("6F") || ch.endsWith("A3") || ch.endsWith("71")) sb.append('☐');
                else if (ch.endsWith("FE") || ch.endsWith("FD") || ch.endsWith("78") || ch.endsWith("FC")) sb.append('☑');
            } else if (isW(c, "drawing") || isW(c, "pict") || "object".equals(c.getLocalName())) {
                ctx.note.hadImages = true;
            }
        }
        if (sb.length() == 0) return;
        Run run = new Run(sb.toString());
        run.b = bold; run.i = italic; run.u = under; run.s = strike;
        b.runs.add(run);
    }
}

package app.privatenotes;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Builds export files (Word .docx, plain text, zip of several) from the page model the UI sends. */
final class Exporter {
    interface ImageSource { byte[] get(String id) throws Exception; }

    static final class Output { String name; String mime; byte[] bytes; int count; String format; }

    /** spec: {format:"txt"|"docx", name, files:[{name, text} | {name, doc:{title, blocks}}]} */
    static Output build(JSONObject spec, ImageSource images) throws Exception {
        String format = spec.getString("format");
        JSONArray files = spec.getJSONArray("files");
        Map<String, byte[]> out = new LinkedHashMap<>();
        for (int k = 0; k < files.length(); k++) {
            JSONObject f = files.getJSONObject(k);
            byte[] data = "docx".equals(format)
                    ? docx(f.getJSONObject("doc"), images)
                    : f.getString("text").replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8);
            String name = safeName(f.getString("name"));
            String unique = name;
            for (int n = 2; out.containsKey(unique); n++) {
                int dot = name.lastIndexOf('.');
                unique = name.substring(0, dot) + " (" + n + ")" + name.substring(dot);
            }
            out.put(unique, data);
        }
        Output o = new Output();
        o.count = out.size();
        o.format = format;
        if (out.size() == 1) {
            Map.Entry<String, byte[]> e = out.entrySet().iterator().next();
            o.name = e.getKey();
            o.bytes = e.getValue();
            o.mime = "docx".equals(format) ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document" : "text/plain";
        } else {
            o.name = safeName(spec.optString("name", "LocalNote")) + ".zip";
            o.bytes = zip(out);
            o.mime = "application/zip";
        }
        return o;
    }

    static String safeName(String s) {
        String n = s == null ? "" : s.replaceAll("[\\\\/:*?\"<>|\\x00-\\x1f]", " ").replaceAll("\\s+", " ").trim();
        if (n.isEmpty() || n.startsWith(".")) n = "Untitled" + n;
        return n.length() > 120 ? n.substring(0, 120) : n;
    }

    static byte[] zip(Map<String, byte[]> files) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        ZipOutputStream z = new ZipOutputStream(bo);
        for (Map.Entry<String, byte[]> e : files.entrySet()) {
            z.putNextEntry(new ZipEntry(e.getKey()));
            z.write(e.getValue());
            z.closeEntry();
        }
        z.close();
        return bo.toByteArray();
    }

    // ------------------------------------------------------------------ docx

    private static final long CONTENT_EMU = 9026L * 635L; // A4 width minus 1" margins, in EMU
    private static final int CONTENT_TWIPS = 9026;

    private static final class Ctx {
        final StringBuilder body = new StringBuilder();
        final List<byte[]> media = new ArrayList<>();
        final List<String> mediaExt = new ArrayList<>();
        final List<Integer> orderedLists = new ArrayList<>();
        int drawingId = 1;
        String prevType = "";
        int currentOl = 0;
        ImageSource images;
    }

    static byte[] docx(JSONObject doc, ImageSource images) throws Exception {
        Ctx c = new Ctx();
        c.images = images;
        String title = doc.optString("title", "");
        if (!title.isEmpty()) c.body.append("<w:p><w:pPr><w:pStyle w:val=\"Title\"/></w:pPr>").append(run(title, false, false, false, false, null, null)).append("</w:p>");
        JSONArray blocks = doc.optJSONArray("blocks");
        String last = "";
        if (blocks != null) for (int k = 0; k < blocks.length(); k++) { last = block(blocks.getJSONObject(k), c); }
        if ("table".equals(last) || c.body.length() == 0) c.body.append("<w:p/>");

        String document = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                + "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\""
                + " xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
                + " xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\""
                + " xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\""
                + " xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><w:body>"
                + c.body
                + "<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\" w:header=\"708\" w:footer=\"708\" w:gutter=\"0\"/></w:sectPr>"
                + "</w:body></w:document>";

        StringBuilder rels = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rIdStyles\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
                + "<Relationship Id=\"rIdNumbering\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering\" Target=\"numbering.xml\"/>");
        for (int k = 0; k < c.media.size(); k++) {
            rels.append("<Relationship Id=\"rIdImg").append(k + 1).append("\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/image\" Target=\"media/image")
                .append(k + 1).append('.').append(c.mediaExt.get(k)).append("\"/>");
        }
        rels.append("</Relationships>");

        StringBuilder numbering = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><w:numbering xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
                + "<w:abstractNum w:abstractNumId=\"0\"><w:multiLevelType w:val=\"singleLevel\"/><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"bullet\"/><w:lvlText w:val=\"•\"/><w:lvlJc w:val=\"left\"/><w:pPr><w:ind w:left=\"720\" w:hanging=\"360\"/></w:pPr></w:lvl></w:abstractNum>"
                + "<w:abstractNum w:abstractNumId=\"1\"><w:multiLevelType w:val=\"singleLevel\"/><w:lvl w:ilvl=\"0\"><w:start w:val=\"1\"/><w:numFmt w:val=\"decimal\"/><w:lvlText w:val=\"%1.\"/><w:lvlJc w:val=\"left\"/><w:pPr><w:ind w:left=\"720\" w:hanging=\"360\"/></w:pPr></w:lvl></w:abstractNum>"
                + "<w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num>");
        for (int id : c.orderedLists) {
            numbering.append("<w:num w:numId=\"").append(id).append("\"><w:abstractNumId w:val=\"1\"/><w:lvlOverride w:ilvl=\"0\"><w:startOverride w:val=\"1\"/></w:lvlOverride></w:num>");
        }
        numbering.append("</w:numbering>");

        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("[Content_Types].xml", utf8("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                + "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                + "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                + "<Default Extension=\"jpeg\" ContentType=\"image/jpeg\"/><Default Extension=\"png\" ContentType=\"image/png\"/>"
                + "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
                + "<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>"
                + "<Override PartName=\"/word/numbering.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml\"/>"
                + "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>"
                + "</Types>"));
        files.put("_rels/.rels", utf8("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
                + "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
                + "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/>"
                + "</Relationships>"));
        files.put("docProps/core.xml", utf8("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">"
                + "<dc:title>" + esc(title) + "</dc:title><dc:creator>Private Notes</dc:creator></cp:coreProperties>"));
        files.put("word/document.xml", utf8(document));
        files.put("word/_rels/document.xml.rels", utf8(rels.toString()));
        files.put("word/styles.xml", utf8(STYLES));
        files.put("word/numbering.xml", utf8(numbering.toString()));
        for (int k = 0; k < c.media.size(); k++) files.put("word/media/image" + (k + 1) + "." + c.mediaExt.get(k), c.media.get(k));
        return zip(files);
    }

    private static String block(JSONObject b, Ctx c) throws Exception {
        String type = b.optString("type", "p");
        if (!"ol".equals(type)) c.currentOl = 0;
        StringBuilder s = c.body;
        switch (type) {
            case "h1": case "h2": case "h3":
                s.append("<w:p><w:pPr><w:pStyle w:val=\"Heading").append(type.charAt(1)).append("\"/></w:pPr>").append(runs(b.optJSONArray("runs"), false, false)).append("</w:p>");
                break;
            case "ul":
                s.append("<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr>").append(runs(b.optJSONArray("runs"), false, false)).append("</w:p>");
                break;
            case "ol":
                if (c.currentOl == 0) { c.currentOl = 10 + c.orderedLists.size(); c.orderedLists.add(c.currentOl); }
                s.append("<w:p><w:pPr><w:pStyle w:val=\"ListParagraph\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"").append(c.currentOl).append("\"/></w:numPr></w:pPr>").append(runs(b.optJSONArray("runs"), false, false)).append("</w:p>");
                break;
            case "todo": {
                boolean checked = b.optBoolean("checked");
                s.append("<w:p><w:pPr><w:ind w:left=\"360\" w:hanging=\"360\"/></w:pPr>")
                 .append("<w:r><w:rPr><w:rFonts w:ascii=\"Segoe UI Symbol\" w:hAnsi=\"Segoe UI Symbol\"/></w:rPr><w:t xml:space=\"preserve\">").append(checked ? "☑" : "☐").append(" </w:t></w:r>")
                 .append(runs(b.optJSONArray("runs"), checked, checked)).append("</w:p>");
                break;
            }
            case "quote":
                s.append("<w:p><w:pPr><w:pStyle w:val=\"Quote\"/></w:pPr>").append(runs(b.optJSONArray("runs"), false, false)).append("</w:p>");
                break;
            case "hr":
                s.append("<w:p><w:pPr><w:pBdr><w:bottom w:val=\"single\" w:sz=\"6\" w:space=\"1\" w:color=\"BFBFBF\"/></w:pBdr></w:pPr></w:p>");
                break;
            case "table":
                table(b.optJSONArray("rows"), c);
                break;
            case "img":
                image(b.optJSONObject("img"), c);
                break;
            default:
                s.append("<w:p>").append(runs(b.optJSONArray("runs"), false, false)).append("</w:p>");
        }
        return type;
    }

    private static void table(JSONArray rows, Ctx c) throws Exception {
        if (rows == null || rows.length() == 0) return;
        int cols = 1;
        for (int r = 0; r < rows.length(); r++) cols = Math.max(cols, rows.getJSONArray(r).length());
        int w = CONTENT_TWIPS / cols;
        StringBuilder s = c.body;
        s.append("<w:tbl><w:tblPr><w:tblW w:w=\"5000\" w:type=\"pct\"/><w:tblBorders>");
        for (String side : new String[]{"top", "left", "bottom", "right", "insideH", "insideV"})
            s.append("<w:").append(side).append(" w:val=\"single\" w:sz=\"4\" w:space=\"0\" w:color=\"D9D9D6\"/>");
        s.append("</w:tblBorders><w:tblLayout w:type=\"fixed\"/><w:tblCellMar><w:top w:w=\"60\" w:type=\"dxa\"/><w:left w:w=\"100\" w:type=\"dxa\"/><w:bottom w:w=\"60\" w:type=\"dxa\"/><w:right w:w=\"100\" w:type=\"dxa\"/></w:tblCellMar></w:tblPr><w:tblGrid>");
        for (int k = 0; k < cols; k++) s.append("<w:gridCol w:w=\"").append(w).append("\"/>");
        s.append("</w:tblGrid>");
        for (int r = 0; r < rows.length(); r++) {
            JSONArray row = rows.getJSONArray(r);
            boolean header = r == 0;
            s.append("<w:tr>");
            for (int k = 0; k < cols; k++) {
                s.append("<w:tc><w:tcPr><w:tcW w:w=\"").append(w).append("\" w:type=\"dxa\"/>");
                if (header) s.append("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"F7F7F5\"/>");
                s.append("</w:tcPr><w:p>");
                if (k < row.length()) {
                    JSONObject cell = row.optJSONObject(k);
                    s.append(runs(cell == null ? null : cell.optJSONArray("runs"), false, header));
                }
                s.append("</w:p></w:tc>");
            }
            s.append("</w:tr>");
        }
        s.append("</w:tbl>");
    }

    private static void image(JSONObject img, Ctx c) throws Exception {
        if (img == null) return;
        byte[] data;
        try { data = c.images.get(img.getString("id")); } catch (Exception e) { data = null; }
        if (data == null || data.length < 8) return;
        String ext = (data[0] & 0xff) == 0x89 && data[1] == 'P' ? "png" : "jpeg";
        c.media.add(data);
        c.mediaExt.add(ext);
        int n = c.media.size();
        int id = c.drawingId++;
        double pct = Math.max(10, Math.min(100, img.optInt("w", 100))) / 100.0;
        int pw = Math.max(1, img.optInt("pw", 4)), ph = Math.max(1, img.optInt("ph", 3));
        long cx = (long) (CONTENT_EMU * pct);
        long cy = cx * ph / pw;
        c.body.append("<w:p><w:r><w:drawing><wp:inline distT=\"0\" distB=\"0\" distL=\"0\" distR=\"0\"><wp:extent cx=\"").append(cx).append("\" cy=\"").append(cy).append("\"/>")
         .append("<wp:docPr id=\"").append(id).append("\" name=\"Picture ").append(id).append("\"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect=\"1\"/></wp:cNvGraphicFramePr>")
         .append("<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\"><pic:pic><pic:nvPicPr><pic:cNvPr id=\"").append(id).append("\" name=\"image").append(n).append('.').append(ext).append("\"/><pic:cNvPicPr/></pic:nvPicPr>")
         .append("<pic:blipFill><a:blip r:embed=\"rIdImg").append(n).append("\"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>")
         .append("<pic:spPr><a:xfrm><a:off x=\"0\" y=\"0\"/><a:ext cx=\"").append(cx).append("\" cy=\"").append(cy).append("\"/></a:xfrm><a:prstGeom prst=\"rect\"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>");
    }

    private static String runs(JSONArray runs, boolean grey, boolean forceBold) throws Exception {
        if (runs == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int k = 0; k < runs.length(); k++) {
            JSONObject r = runs.getJSONObject(k);
            String color = hex(r.optString("c", ""));
            if (grey && color == null) color = "9B9A97";
            sb.append(run(r.optString("t", ""), forceBold || r.optBoolean("b"), r.optBoolean("i"), r.optBoolean("u"),
                    r.optBoolean("s") || grey, color, hex(r.optString("bg", ""))));
        }
        return sb.toString();
    }

    private static String hex(String s) {
        if (s == null) return null;
        s = s.replace("#", "");
        return s.matches("[0-9a-fA-F]{6}") ? s.toUpperCase() : null;
    }

    private static String run(String text, boolean b, boolean i, boolean u, boolean s, String color, String bg) {
        if (text.isEmpty()) return "";
        StringBuilder rp = new StringBuilder();
        if (b) rp.append("<w:b/>");
        if (i) rp.append("<w:i/>");
        if (s) rp.append("<w:strike/>");
        if (color != null) rp.append("<w:color w:val=\"").append(color).append("\"/>");
        if (u) rp.append("<w:u w:val=\"single\"/>");
        if (bg != null) rp.append("<w:shd w:val=\"clear\" w:color=\"auto\" w:fill=\"").append(bg).append("\"/>");
        StringBuilder out = new StringBuilder("<w:r>");
        if (rp.length() > 0) out.append("<w:rPr>").append(rp).append("</w:rPr>");
        StringBuilder chunk = new StringBuilder();
        for (int k = 0; k < text.length(); k++) {
            char ch = text.charAt(k);
            if (ch == '\n' || ch == '\t') {
                if (chunk.length() > 0) { out.append("<w:t xml:space=\"preserve\">").append(esc(chunk.toString())).append("</w:t>"); chunk.setLength(0); }
                out.append(ch == '\n' ? "<w:br/>" : "<w:tab/>");
            } else chunk.append(ch);
        }
        if (chunk.length() > 0) out.append("<w:t xml:space=\"preserve\">").append(esc(chunk.toString())).append("</w:t>");
        return out.append("</w:r>").toString();
    }

    static String esc(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int k = 0; k < s.length(); k++) {
            char ch = s.charAt(k);
            switch (ch) {
                case '&': sb.append("&amp;"); break;
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '"': sb.append("&quot;"); break;
                default:
                    if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') continue;
                    if (ch == 0xFFFE || ch == 0xFFFF) continue;
                    sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    private static final String STYLES = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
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

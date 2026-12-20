package org.json;
import java.util.*;
/** Small stand-in for Android's org.json (enough for off-device tests). */
public class JSONObject {
  final LinkedHashMap<String,Object> m = new LinkedHashMap<>();
  public static final Object NULL = new Object() { public String toString() { return "null"; } };
  public JSONObject() {}
  public JSONObject(String s) throws JSONException { Object o = new P(s).value(); if (!(o instanceof JSONObject)) throw new JSONException("not an object"); m.putAll(((JSONObject) o).m); }
  public JSONObject put(String k, Object v) throws JSONException { m.put(k, v); return this; }
  public JSONObject put(String k, boolean v) throws JSONException { m.put(k, v); return this; }
  public JSONObject put(String k, long v) throws JSONException { m.put(k, v); return this; }
  public JSONObject put(String k, int v) throws JSONException { m.put(k, (long) v); return this; }
  public Object opt(String k) { return m.get(k); }
  public boolean has(String k) { return m.containsKey(k); }
  public String getString(String k) throws JSONException { Object v = m.get(k); if (v == null) throw new JSONException("no " + k); return String.valueOf(v); }
  public String optString(String k, String d) { Object v = m.get(k); return v == null || v == NULL ? d : String.valueOf(v); }
  public String optString(String k) { return optString(k, ""); }
  public boolean optBoolean(String k) { return Boolean.TRUE.equals(m.get(k)); }
  public int optInt(String k, int d) { Object v = m.get(k); return v instanceof Number ? ((Number) v).intValue() : d; }
  public int optInt(String k) { return optInt(k, 0); }
  public JSONArray getJSONArray(String k) throws JSONException { Object v = m.get(k); if (v instanceof JSONArray) return (JSONArray) v; throw new JSONException("no array " + k); }
  public JSONArray optJSONArray(String k) { Object v = m.get(k); return v instanceof JSONArray ? (JSONArray) v : null; }
  public JSONObject getJSONObject(String k) throws JSONException { Object v = m.get(k); if (v instanceof JSONObject) return (JSONObject) v; throw new JSONException("no object " + k); }
  public JSONObject optJSONObject(String k) { Object v = m.get(k); return v instanceof JSONObject ? (JSONObject) v : null; }
  public static String quote(String s) {
    StringBuilder b = new StringBuilder("\"");
    for (char c : s.toCharArray()) { if (c == '"' || c == '\\') b.append('\\').append(c); else if (c == '\n') b.append("\\n"); else if (c == '/') b.append("\\/"); else if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
    return b.append('"').toString();
  }
  static String str(Object v) { return v instanceof String ? quote((String) v) : String.valueOf(v); }
  @Override public String toString() {
    StringBuilder b = new StringBuilder("{"); boolean f = true;
    for (Map.Entry<String,Object> e : m.entrySet()) { if (!f) b.append(','); f = false; b.append(quote(e.getKey())).append(':').append(str(e.getValue())); }
    return b.append('}').toString();
  }
  static final class P {
    final String s; int i;
    P(String s) { this.s = s; }
    void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
    Object value() throws JSONException {
      ws(); char c = s.charAt(i);
      if (c == '{') { i++; JSONObject o = new JSONObject(); ws(); if (s.charAt(i) == '}') { i++; return o; }
        while (true) { ws(); String k = string(); ws(); i++; o.m.put(k, value()); ws(); char d = s.charAt(i++); if (d == '}') return o; } }
      if (c == '[') { i++; JSONArray a = new JSONArray(); ws(); if (s.charAt(i) == ']') { i++; return a; }
        while (true) { a.l.add(value()); ws(); char d = s.charAt(i++); if (d == ']') return a; } }
      if (c == '"') return string();
      int j = i; while (j < s.length() && ",}] \n\r\t".indexOf(s.charAt(j)) < 0) j++;
      String t = s.substring(i, j); i = j;
      if (t.equals("true")) return true; if (t.equals("false")) return false; if (t.equals("null")) return NULL;
      if (t.contains(".") || t.contains("e") || t.contains("E")) return Double.valueOf(t);
      return Long.valueOf(t);
    }
    String string() {
      StringBuilder b = new StringBuilder(); i++;
      while (s.charAt(i) != '"') { char c = s.charAt(i++); if (c == '\\') { char e = s.charAt(i++);
        switch (e) { case 'n': b.append('\n'); break; case 't': b.append('\t'); break; case 'r': b.append('\r'); break; case 'b': b.append('\b'); break; case 'f': b.append('\f'); break;
          case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break; default: b.append(e); } } else b.append(c); }
      i++; return b.toString();
    }
  }
}

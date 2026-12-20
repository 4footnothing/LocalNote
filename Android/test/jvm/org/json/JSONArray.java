package org.json;
import java.util.*;
public class JSONArray {
  final List<Object> l = new ArrayList<>();
  public JSONArray() {}
  public JSONArray(String s) throws JSONException { Object o = new JSONObject.P(s).value(); if (!(o instanceof JSONArray)) throw new JSONException("not an array"); l.addAll(((JSONArray) o).l); }
  public int length() { return l.size(); }
  public Object get(int k) { return l.get(k); }
  public JSONArray put(Object v) { l.add(v); return this; }
  public JSONObject getJSONObject(int k) throws JSONException { Object v = l.get(k); if (v instanceof JSONObject) return (JSONObject) v; throw new JSONException("not object"); }
  public JSONObject optJSONObject(int k) { Object v = k < l.size() ? l.get(k) : null; return v instanceof JSONObject ? (JSONObject) v : null; }
  public JSONArray getJSONArray(int k) throws JSONException { Object v = l.get(k); if (v instanceof JSONArray) return (JSONArray) v; throw new JSONException("not array"); }
  @Override public String toString() { StringBuilder b = new StringBuilder("["); for (int k = 0; k < l.size(); k++) { if (k > 0) b.append(','); b.append(JSONObject.str(l.get(k))); } return b.append(']').toString(); }
}

import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import org.json.*;

public class TransferTest {
  static Class<?> vc; static Method dispatch; static int fails = 0;
  static JSONObject call(Object v, String m, String a) throws Exception {
    try { return (JSONObject) dispatch.invoke(v, m, a); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static Object inv(Object v, String name, Class<?>[] types, Object... args) throws Exception {
    Method m = vc.getDeclaredMethod(name, types); m.setAccessible(true);
    try { return m.invoke(v, args); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static void set(Object v, String f, Object val) throws Exception { Field fl = vc.getDeclaredField(f); fl.setAccessible(true); fl.set(v, val); }
  static Object get(Object v, String f) throws Exception { Field fl = vc.getDeclaredField(f); fl.setAccessible(true); return fl.get(v); }
  static void check(boolean c, String msg) { System.out.println((c ? "PASS " : "FAIL ") + msg); if (!c) fails++; }
  static Object newVault(File dir) throws Exception {
    dir.mkdirs();
    Map<String,Object> store = new HashMap<>();
    ClassLoader cl = TransferTest.class.getClassLoader();
    Class<?> spC = Class.forName("android.content.SharedPreferences"), edC = Class.forName("android.content.SharedPreferences$Editor");
    Object[] ed = new Object[1];
    ed[0] = Proxy.newProxyInstance(cl, new Class<?>[]{edC}, (p, m, a) -> { String n = m.getName();
      if (n.startsWith("put")) { store.put((String) a[0], a[1]); return p; } if (n.equals("commit")) return true; return (n.equals("remove") || n.equals("apply")) ? (n.equals("apply") ? null : p) : null; });
    Object prefs = Proxy.newProxyInstance(cl, new Class<?>[]{spC}, (p, m, a) -> { String n = m.getName();
      if (n.equals("edit")) return ed[0]; if (n.startsWith("get")) return store.containsKey(a[0]) ? store.get(a[0]) : a[1]; return null; });
    Field uf = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe"); uf.setAccessible(true);
    Object v = ((sun.misc.Unsafe) uf.get(null)).allocateInstance(vc);
    set(v, "prefs", prefs); set(v, "file", new File(dir, "vault.bin")); set(v, "tmp", new File(dir, "vault.tmp"));
    set(v, "imgDir", new File(dir, "images")); set(v, "logFile", new File(dir, "log.bin")); set(v, "random", new SecureRandom());
    set(v, "transferDir", new File(dir, "cache/transfer"));
    return v;
  }
  static List<String> logEvents(Object v) throws Exception {
    JSONArray a = new JSONArray(call(v, "getLog", "").getString("log")); List<String> out = new ArrayList<>();
    for (int k = 0; k < a.length(); k++) out.add(((JSONObject) a.get(k)).getString("e")); return out;
  }
  static Object restoreFrom(Object v, File f, String pin) throws Exception {
    Method m = vc.getDeclaredMethod("restoreFrom", InputStream.class, String.class); m.setAccessible(true);
    try { return m.invoke(v, new FileInputStream(f), pin); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  public static void main(String[] args) throws Exception {
    vc = Class.forName("app.privatenotes.Vault");
    dispatch = vc.getDeclaredMethod("dispatch", String.class, String.class); dispatch.setAccessible(true);
    File root = Files.createTempDirectory("xfer").toFile();
    String PIN = "7302948116";
    // ---------------- phone A
    Object A = newVault(new File(root, "A"));
    call(A, "setup", "{\"pin\":\"" + PIN + "\",\"data\":\"{}\"}");
    Random rnd = new Random(1);
    Map<String, byte[]> imgs = new LinkedHashMap<>();
    for (int k = 0; k < 4; k++) { byte[] b = new byte[k == 0 ? 50 : 700_000]; rnd.nextBytes(b); b[0] = (byte) 0x89; b[1] = 'P';
      imgs.put((String) inv(A, "storeImage", new Class<?>[]{byte[].class}, (Object) b), b); }
    StringBuilder html = new StringBuilder("<div>SECRETWORD in note</div>");
    for (String id : imgs.keySet()) html.append("<div class=\\\"img\\\" data-img=\\\"").append(id).append("\\\"></div>");
    String data = "{\"v\":1,\"prefs\":{\"sort\":\"az\"},\"folders\":[{\"id\":\"f\",\"name\":\"Work\"}],\"notes\":[{\"id\":\"a\",\"title\":\"Café é 🎉\",\"html\":\"" + html + "\",\"folder\":\"f\"}]}";
    call(A, "save", data);
    call(A, "logEvent", "Imported 3 notes");
    check(call(A, "prepareTransfer", "0000000000").getString("error").equals("wrong_pin"), "transfer needs the correct PIN again");
    long t0 = System.nanoTime();
    JSONObject pr = call(A, "prepareTransfer", PIN);
    File pkg = (File) get(A, "transferFile");
    check(pr.optBoolean("ok") && pkg.exists(), "transfer file created: " + pkg.length() / 1024 + " KB, 4 images (" + (System.nanoTime() - t0) / 1_000_000 + " ms)");
    byte[] raw = Files.readAllBytes(pkg.toPath());
    String rawS = new String(raw, StandardCharsets.ISO_8859_1);
    check(!rawS.contains("SECRETWORD") && !rawS.contains("Work") && !rawS.contains("Imported"), "transfer file contains no readable text");
    check(raw.length > 2_100_000, "spans several 1 MB chunks");
    File copy = new File(root, "transfer.pnt"); Files.copy(pkg.toPath(), copy.toPath());
    call(A, "lock", "");
    check(!pkg.exists(), "locking deletes the transfer file from the cache");

    // ---------------- phone B
    File bdir = new File(root, "B");
    Object B = newVault(bdir);
    check(((JSONObject) restoreFrom(B, copy, "7302948117")).getString("error").equals("wrong_pin"), "wrong PIN can't restore");
    File[] leftovers = new File(bdir, "images").listFiles();
    check(!new File(bdir, "vault.bin").exists() && (leftovers == null || leftovers.length == 0), "nothing left behind after a failed restore");
    // tampered middle chunk
    byte[] bad = raw.clone(); bad[1_500_000] ^= 1; File badF = new File(root, "bad.pnt"); Files.write(badF.toPath(), bad);
    check(((JSONObject) restoreFrom(B, badF, PIN)).getString("error").equals("damaged") && !new File(bdir, "vault.bin").exists(), "a changed byte is detected");
    // truncated (last chunk missing)
    byte[] cut = Arrays.copyOf(raw, raw.length - 300); File cutF = new File(root, "cut.pnt"); Files.write(cutF.toPath(), cut);
    check(((JSONObject) restoreFrom(B, cutF, PIN)).getString("error").equals("damaged") && !new File(bdir, "vault.bin").exists(), "a cut-off file is detected");
    t0 = System.nanoTime();
    JSONObject r = (JSONObject) restoreFrom(B, copy, PIN);
    check(r.optBoolean("ok") && r.getString("data").equals(data), "restore brings back exactly the same notes (" + (System.nanoTime() - t0) / 1_000_000 + " ms)");
    boolean allImgs = true;
    for (Map.Entry<String, byte[]> e : imgs.entrySet()) allImgs &= Arrays.equals((byte[]) inv(B, "readImage", new Class<?>[]{String.class}, e.getKey()), e.getValue());
    check(allImgs, "all 4 images restored byte-for-byte, same ids");
    List<String> ev = logEvents(B);
    check(ev.contains("Imported 3 notes") && ev.get(ev.size() - 1).startsWith("Restored from a transfer"), "activity log carried over: " + ev);
    call(B, "lock", "");
    check(call(B, "unlock", PIN).getString("data").equals(data), "new phone unlocks with the same PIN");
    byte[] vb = Files.readAllBytes(new File(bdir, "vault.bin").toPath());
    check(vb[4] == 2 && vb[6] == 2, "new phone's vault uses Argon2id");
    check(((JSONObject) restoreFrom(B, copy, PIN)).getString("error").equals("exists"), "restore never overwrites an existing vault");
    // A still intact
    check(call(A, "unlock", PIN).getString("data").equals(data), "the original phone keeps its notes");
    System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
    System.exit(fails == 0 ? 0 : 1);
  }
}

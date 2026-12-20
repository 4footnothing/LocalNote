import java.io.File;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import org.json.*;

/** Runs the real Vault / Exporter / Importer classes on the JVM with Android pieces stubbed. */
public class V12Test {
  static Object vault; static Class<?> vc; static Method dispatch; static int fails = 0;
  static JSONObject call(String m, String a) throws Exception {
    try { return (JSONObject) dispatch.invoke(vault, m, a); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static Object inv(String name, Class<?>[] types, Object... args) throws Exception {
    Method m = vc.getDeclaredMethod(name, types); m.setAccessible(true);
    try { return m.invoke(vault, args); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static void check(boolean c, String msg) { System.out.println((c ? "PASS " : "FAIL ") + msg); if (!c) fails++; }

  static Object newVault(File dir, Map<String,Object> store) throws Exception {
    ClassLoader cl = V12Test.class.getClassLoader();
    Class<?> spC = Class.forName("android.content.SharedPreferences"), edC = Class.forName("android.content.SharedPreferences$Editor");
    Object[] ed = new Object[1];
    ed[0] = Proxy.newProxyInstance(cl, new Class<?>[]{edC}, (p, m, a) -> { String n = m.getName();
      if (n.startsWith("put")) { store.put((String) a[0], a[1]); return p; } if (n.equals("commit")) return true; return n.equals("remove") ? p : null; });
    Object prefs = Proxy.newProxyInstance(cl, new Class<?>[]{spC}, (p, m, a) -> { String n = m.getName();
      if (n.equals("edit")) return ed[0]; if (n.startsWith("get")) return store.containsKey(a[0]) ? store.get(a[0]) : a[1]; return null; });
    Field uf = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe"); uf.setAccessible(true);
    Object v = ((sun.misc.Unsafe) uf.get(null)).allocateInstance(vc);
    for (Object[] f : new Object[][]{{"prefs", prefs}, {"file", new File(dir, "vault.bin")}, {"tmp", new File(dir, "vault.tmp")},
        {"imgDir", new File(dir, "images")}, {"logFile", new File(dir, "log.bin")}, {"transferDir", new File(dir, "cache")}, {"random", new SecureRandom()}}) {
      try { Field fl = vc.getDeclaredField((String) f[0]); fl.setAccessible(true); fl.set(v, f[1]); } catch (NoSuchFieldException ignored) { }
    }
    return v;
  }

  public static void main(String[] args) throws Exception {
    String mode = args[0];
    vc = Class.forName("app.privatenotes.Vault");
    dispatch = vc.getDeclaredMethod("dispatch", String.class, String.class); dispatch.setAccessible(true);
    File dir = new File(args[1]); dir.mkdirs();
    Map<String,Object> store = new HashMap<>();
    vault = newVault(dir, store);

    if (mode.equals("create-old")) {   // run with the v1.1 classes on the classpath
      String data = new String(Files.readAllBytes(Paths.get(args[2])), StandardCharsets.UTF_8);
      System.out.println(call("setup", "{\"pin\":\"4829150000\",\"data\":" + JSONObject.quote(data) + "}"));
      System.out.println(call("save", data));
      return;
    }
    if (mode.equals("open-new")) {     // run with the new classes: must open the old vault untouched
      String expected = new String(Files.readAllBytes(Paths.get(args[2])), StandardCharsets.UTF_8);
      byte[] before = Files.readAllBytes(new File(dir, "vault.bin").toPath());
      JSONObject r = call("unlock", "4829150000");
      check(r.optBoolean("ok"), "new version unlocks a vault made by v1.1");
      check(r.getString("data").equals(expected), "every note from v1.1 comes back byte-for-byte");
      check(Arrays.equals(before, Files.readAllBytes(new File(dir, "vault.bin").toPath())), "opening does not rewrite or alter the old vault file");
      check(call("save", expected).optBoolean("ok") && call("lock", "").optBoolean("ok") && call("unlock", "4829150000").getString("data").equals(expected), "saving with the new version keeps everything");
      System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED"); System.exit(fails == 0 ? 0 : 1);
    }

    // ---- images, log, export on a fresh vault
    check(call("setup", "{\"pin\":\"1234567890\",\"data\":\"{}\"}").optBoolean("ok"), "setup");
    byte[] png = Files.readAllBytes(Paths.get(args[2]));
    String id = (String) inv("storeImage", new Class<?>[]{byte[].class}, (Object) png);
    File imgFile = new File(dir, "images/" + id + ".bin");
    byte[] raw = Files.readAllBytes(imgFile.toPath());
    check(id.matches("[0-9a-f]{16}") && raw.length == png.length + 32, "image stored encrypted (" + raw.length + " bytes)");
    check(!new String(raw, StandardCharsets.ISO_8859_1).contains("IHDR"), "stored image is not readable as a PNG");
    check(Arrays.equals((byte[]) inv("readImage", new Class<?>[]{String.class}, id), png), "image decrypts back exactly");
    JSONObject gi = call("getImage", id);
    check(gi.getString("data").startsWith("data:image/png;base64,iVBOR"), "getImage returns a data URL");
    raw[raw.length - 3] ^= 1; Files.write(imgFile.toPath(), raw);
    boolean threw = false; try { inv("readImage", new Class<?>[]{String.class}, id); } catch (Exception e) { threw = true; }
    check(threw, "tampered image rejected");
    raw[raw.length - 3] ^= 1; Files.write(imgFile.toPath(), raw);
    String id2 = (String) inv("storeImage", new Class<?>[]{byte[].class}, (Object) png);
    new File(dir, "images/" + id2 + ".bin").setLastModified(System.currentTimeMillis() - 3600_000L);
    imgFile.setLastModified(System.currentTimeMillis() - 3600_000L);
    check(call("gcImages", id).getString("deleted").equals("1") && imgFile.exists() && !new File(dir, "images/" + id2 + ".bin").exists(), "clean-up deletes only unreferenced images");
    String id3 = (String) inv("storeImage", new Class<?>[]{byte[].class}, (Object) png);
    check(call("gcImages", id).getString("deleted").equals("0") && new File(dir, "images/" + id3 + ".bin").exists(), "brand-new images are never cleaned up");
    threw = false; try { call("getImage", "../vault"); } catch (Exception e) { threw = true; }
    check(threw, "image ids can't reach other files");

    // ---- access log
    call("lock", ""); call("unlock", "9999999999"); call("unlock", "1234567890");
    call("logEvent", "Imported 3 notes");
    JSONArray log = new JSONArray(call("getLog", "").getString("log"));
    List<String> events = new ArrayList<>();
    for (int k = 0; k < log.length(); k++) events.add(((JSONObject) log.get(k)).getString("e"));
    System.out.println("log: " + events);
    check(events.equals(Arrays.asList("PIN created", "Wrong PIN entered", "Unlocked", "Imported 3 notes")), "log records setup, wrong PIN, unlock, import");
    check(((JSONObject) log.get(0)).has("d") && ((JSONObject) log.get(0)).has("t"), "entries carry time and device");
    for (int k = 0; k < 320; k++) call("logEvent", "e" + k);
    check(new JSONArray(call("getLog", "").getString("log")).length() == 300, "log capped at 300 entries");
    call("clearLog", "");
    log = new JSONArray(call("getLog", "").getString("log"));
    check(log.length() == 1 && ((JSONObject) log.get(0)).getString("e").equals("Activity log cleared"), "clear log leaves one entry");
    call("lock", "");
    check(call("getLog", "").getString("error").equals("locked"), "log can't be read while locked");
    call("unlock", "1234567890");

    // ---- exporter (Word + text + zip) from the page model the UI produced
    JSONObject spec = new JSONObject(new String(Files.readAllBytes(Paths.get(args[3])), StandardCharsets.UTF_8));
    Class<?> ex = Class.forName("app.privatenotes.Exporter");
    Class<?> src = Class.forName("app.privatenotes.Exporter$ImageSource");
    Object images = Proxy.newProxyInstance(V12Test.class.getClassLoader(), new Class<?>[]{src}, (p, m, a) -> png);
    Method build = ex.getDeclaredMethod("build", JSONObject.class, src); build.setAccessible(true);
    Object out = build.invoke(null, spec, images);
    Field fb = out.getClass().getDeclaredField("bytes"), fn = out.getClass().getDeclaredField("name"); fb.setAccessible(true); fn.setAccessible(true);
    Files.write(Paths.get(args[4], (String) fn.get(out)), (byte[]) fb.get(out));
    check(((String) fn.get(out)).endsWith(".docx"), "single page exports as a .docx");
    // two pages -> zip
    JSONObject two = new JSONObject("{\"format\":\"txt\",\"name\":\"Work\",\"files\":[{\"name\":\"A.txt\",\"text\":\"hello\"},{\"name\":\"A.txt\",\"text\":\"world\"}]}");
    Object zo = build.invoke(null, two, images);
    Files.write(Paths.get(args[4], (String) fn.get(zo)), (byte[]) fb.get(zo));
    check(fn.get(zo).equals("Work.zip"), "several pages export as a zip");
    System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
    System.exit(fails == 0 ? 0 : 1);
  }
}

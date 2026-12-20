import java.io.File;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import org.json.*;

public class UpgradeTest {
  static Object vault; static Class<?> vc; static Method dispatch; static int fails = 0;
  static JSONObject call(String m, String a) throws Exception {
    try { return (JSONObject) dispatch.invoke(vault, m, a); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static Object inv(String name, Class<?>[] types, Object... args) throws Exception {
    Method m = vc.getDeclaredMethod(name, types); m.setAccessible(true);
    try { return m.invoke(vault, args); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static void check(boolean c, String msg) { System.out.println((c ? "PASS " : "FAIL ") + msg); if (!c) fails++; }
  static Map<String,Object> store = new HashMap<>();
  static Object newVault(File dir) throws Exception {
    ClassLoader cl = UpgradeTest.class.getClassLoader();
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
  public static void main(String[] a) throws Exception {
    vc = Class.forName("app.privatenotes.Vault");
    dispatch = vc.getDeclaredMethod("dispatch", String.class, String.class); dispatch.setAccessible(true);
    File dir = new File(a[1]); dir.mkdirs();
    vault = newVault(dir);
    String data = new String(Files.readAllBytes(Paths.get(a[2])), StandardCharsets.UTF_8);
    byte[] img = Files.readAllBytes(Paths.get(a[3]));
    if (a[0].equals("create-v12")) {
      System.out.println("v1.2 setup: " + call("setup", "{\"pin\":\"482915\",\"data\":" + JSONObject.quote(data) + "}"));
      String id = "none";
      try { id = (String) inv("storeImage", new Class<?>[]{byte[].class}, (Object) img); } catch (NoSuchMethodException e) { System.out.println("(this version has no images)"); }
      Files.write(new File(dir, "imgid.txt").toPath(), id.getBytes());
      System.out.println("old version saved image " + id);
      return;
    }
    String id = new String(Files.readAllBytes(new File(dir, "imgid.txt").toPath()));
    byte[] before = Files.readAllBytes(new File(dir, "vault.bin").toPath());
    JSONObject st = call("status", "");
    check(st.optBoolean("legacy") && st.optInt("pinLength", 0) == 6, "new app sees the old vault as legacy, 6-digit");
    check(call("unlock", "4829150000").getString("error").equals("bad_pin") && !store.containsKey("fails") , "a 10-digit guess against a 6-digit vault is rejected without counting as an attempt");
    long t0 = System.nanoTime();
    JSONObject r = call("unlock", "482915");
    check(r.optBoolean("ok") && r.getString("data").equals(data) && r.optBoolean("upgrade"), "unlocks with the old 6-digit PIN and asks for the upgrade (" + (System.nanoTime() - t0) / 1_000_000 + " ms)");
    check(Arrays.equals(before, Files.readAllBytes(new File(dir, "vault.bin").toPath())), "unlocking alone does not change the file");
    if (!id.equals("none")) check(Arrays.equals((byte[]) inv("readImage", new Class<?>[]{String.class}, id), img), "old image still opens");
    check(call("upgradePin", "123456").getString("error").equals("bad_pin"), "upgrade refuses anything but 10 digits");
    t0 = System.nanoTime();
    check(call("upgradePin", "0193847562").optBoolean("ok"), "upgrade to Argon2id + 10 digits (" + (System.nanoTime() - t0) / 1_000_000 + " ms)");
    byte[] after = Files.readAllBytes(new File(dir, "vault.bin").toPath());
    check(after[4] == 2 && after[6] == 2 && after[7] == 10, "file now has a v2 header: Argon2id, 10 digits");
    check(call("upgradePin", "1111111111").getString("error").equals("not_needed"), "upgrade can't be repeated to swap PINs without the old one");
    call("lock", "");
    st = call("status", "");
    check(!st.optBoolean("legacy") && st.optInt("pinLength", 0) == 10, "status now reports a 10-digit PIN");
    check(call("unlock", "482915").getString("error").equals("bad_pin"), "old 6-digit PIN no longer works");
    check(call("unlock", "0193847561").getString("error").equals("wrong_pin"), "wrong 10-digit PIN rejected");
    t0 = System.nanoTime();
    r = call("unlock", "0193847562");
    check(r.optBoolean("ok") && r.getString("data").equals(data) && !r.optBoolean("upgrade"), "new PIN unlocks the same notes, no further upgrade (" + (System.nanoTime() - t0) / 1_000_000 + " ms)");
    if (!id.equals("none")) check(Arrays.equals((byte[]) inv("readImage", new Class<?>[]{String.class}, id), img), "images still open after the upgrade");
    check(call("info", "").getString("kdf").equals("Argon2id"), "settings report Argon2id");
    check(call("changePin", "{\"old\":\"0193847562\",\"pin\":\"5556667778\"}").optBoolean("ok"), "change PIN works on the new format");
    call("lock", "");
    check(call("unlock", "5556667778").getString("data").equals(data), "changed PIN unlocks");
    // brand new vault
    File d2 = new File(dir, "fresh"); d2.mkdirs(); store.clear(); vault = newVault(d2);
    check(call("setup", "{\"pin\":\"123456\",\"data\":\"{}\"}").getString("error").equals("bad_pin"), "new vaults refuse a 6-digit PIN");
    check(call("setup", "{\"pin\":\"1234567890\",\"data\":\"{}\"}").optBoolean("ok"), "new vault with a 10-digit PIN");
    byte[] f2 = Files.readAllBytes(new File(d2, "vault.bin").toPath());
    check(f2[4] == 2 && f2[6] == 2, "new vaults use Argon2id from the start");
    System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
    System.exit(fails == 0 ? 0 : 1);
  }
}

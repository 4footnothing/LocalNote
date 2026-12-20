import java.io.File;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import org.json.JSONObject;

public class VaultTest {
  static Object vault; static Method dispatch; static int fails = 0;
  static JSONObject call(String m, String a) throws Exception {
    try { return (JSONObject) dispatch.invoke(vault, m, a); } catch (InvocationTargetException e) { throw (Exception) e.getCause(); }
  }
  static void check(boolean c, String msg) { System.out.println((c ? "PASS " : "FAIL ") + msg); if (!c) fails++; }

  public static void main(String[] args) throws Exception {
    // SharedPreferences backed by a map, via dynamic proxies.
    Map<String,Object> store = new HashMap<>();
    ClassLoader cl = VaultTest.class.getClassLoader();
    Class<?> spC = Class.forName("android.content.SharedPreferences"), edC = Class.forName("android.content.SharedPreferences$Editor");
    Object[] editorHolder = new Object[1];
    editorHolder[0] = Proxy.newProxyInstance(cl, new Class<?>[]{edC}, (p, m, a) -> {
      String n = m.getName();
      if (n.startsWith("put")) { store.put((String) a[0], a[1]); return p; }
      if (n.equals("remove")) { store.remove(a[0]); return p; }
      if (n.equals("commit")) return true;
      return null; });
    Object prefs = Proxy.newProxyInstance(cl, new Class<?>[]{spC}, (p, m, a) -> {
      String n = m.getName();
      if (n.equals("edit")) return editorHolder[0];
      if (n.startsWith("get")) return store.containsKey(a[0]) ? store.get(a[0]) : a[1];
      return null; });

    Class<?> vc = Class.forName("app.privatenotes.Vault");
    Field uf = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe"); uf.setAccessible(true);
    sun.misc.Unsafe U = (sun.misc.Unsafe) uf.get(null);
    vault = U.allocateInstance(vc);
    File dir = Files.createTempDirectory("vault").toFile();
    set(vc, "prefs", prefs); set(vc, "file", new File(dir, "vault.bin")); set(vc, "tmp", new File(dir, "vault.tmp"));
    set(vc, "random", new SecureRandom()); set(vc, "imgDir", new File(dir, "images")); set(vc, "logFile", new File(dir, "log.bin")); set(vc, "transferDir", new File(dir, "cache"));
    dispatch = vc.getDeclaredMethod("dispatch", String.class, String.class); dispatch.setAccessible(true);
    File f = new File(dir, "vault.bin");

    String secret = "{\"v\":1,\"notes\":[{\"title\":\"Bank \\u00e9 \\ud83d\\udd12 TOPSECRETWORD\"}]}";
    check(!call("status", "").optBoolean("setup"), "status: not set up");
    check(call("setup", "{\"pin\":\"1234567890\",\"data\":" + JSONObject.quote(secret) + "}").optBoolean("ok"), "setup ok");
    byte[] raw = Files.readAllBytes(f.toPath());
    check(!new String(raw, "ISO-8859-1").contains("TOPSECRETWORD") && !new String(raw, "UTF-8").contains("Bank"), "file does not contain plaintext");
    check(raw[0] == 'P' && raw[1] == 'N' && raw[5] == 0, "header ok (mode 0 on JVM: no Android keystore)");
    check(call("setup", "{\"pin\":\"1111111111\",\"data\":\"x\"}").getString("error").equals("exists"), "setup refuses to overwrite");
    call("lock", "");
    check(call("save", "{}").getString("error").equals("locked"), "save refused while locked");
    JSONObject r = call("unlock", "0000000000");
    check(r.getString("error").equals("wrong_pin") && r.getString("left").equals("4"), "wrong pin -> 4 left");
    r = call("unlock", "1234567890");
    check(r.optBoolean("ok") && r.getString("data").equals(secret), "unlock returns exact data (unicode intact)");
    String v2 = "{\"v\":1,\"notes\":[]}";
    check(call("save", v2).optBoolean("ok"), "save ok");
    call("lock", "");
    check(call("unlock", "1234567890").getString("data").equals(v2), "saved data round-trips");
    check(call("changePin", "{\"old\":\"9999999999\",\"pin\":\"6543210987\"}").getString("error").equals("wrong_pin"), "change pin rejects wrong old pin");
    check(call("changePin", "{\"old\":\"1234567890\",\"pin\":\"6543210987\"}").optBoolean("ok"), "change pin ok");
    check(call("save", v2 + " ").optBoolean("ok"), "save after pin change ok");
    call("lock", "");
    check(call("unlock", "1234567890").getString("error").equals("wrong_pin"), "old pin no longer works");
    check(call("unlock", "6543210987").getString("data").equals(v2 + " "), "new pin unlocks latest data");
    // tamper detection
    call("lock", "");
    byte[] t = Files.readAllBytes(f.toPath()); t[t.length - 5] ^= 1; Files.write(f.toPath(), t);
    boolean threw = false; try { call("unlock", "6543210987"); } catch (Exception e) { threw = true; }
    check(threw, "tampered file is rejected");
    t[t.length - 5] ^= 1; Files.write(f.toPath(), t);
    // lockout
    for (int i = 0; i < 4; i++) call("unlock", "0000000001");
    r = call("unlock", "0000000002");
    check(r.getString("error").equals("wrong_pin") && Long.parseLong(r.getString("wait")) == 30, "5th wrong attempt -> 30s timeout");
    r = call("unlock", "6543210987");
    check(r.getString("error").equals("locked_out"), "correct pin refused during timeout");
    store.put("until", 0L);
    check(call("unlock", "6543210987").optBoolean("ok"), "unlocks after timeout");
    check(call("erase", "").optBoolean("ok") && !f.exists() && !call("status", "").optBoolean("setup"), "erase removes vault");
    long t0 = System.nanoTime(); call("setup", "{\"pin\":\"1234567890\",\"data\":\"{}\"}"); call("lock", ""); call("unlock", "1234567890");
    System.out.printf("setup+unlock time on this machine: %d ms%n", (System.nanoTime() - t0) / 1_000_000);
    System.out.println(fails == 0 ? "ALL PASSED" : fails + " FAILED");
    System.exit(fails == 0 ? 0 : 1);
  }
  static void set(Class<?> c, String n, Object v) throws Exception { Field f = c.getDeclaredField(n); f.setAccessible(true); f.set(vault, v); }
}

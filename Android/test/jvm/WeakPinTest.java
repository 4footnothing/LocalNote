import java.lang.reflect.Method;

/** Checks Vault.weakPin (same rule as the desktop apps). Run with build/classes and tools/android.jar on the classpath. */
public class WeakPinTest {
  public static void main(String[] a) throws Exception {
    Method m = Class.forName("app.privatenotes.Vault").getDeclaredMethod("weakPin", String.class); m.setAccessible(true);
    String[] weak = { "1111111111", "1234567890", "0123456789", "9876543210", "1212121212", "1234512345", "1357913579", "5550001111", "1231231231" };
    String[] fine = { "4829103756", "7305918264", "5550001234", "2468013579" };
    int fails = 0;
    for (String p : weak) if (!(boolean) m.invoke(null, p)) { System.out.println("FAIL not flagged: " + p); fails++; }
    for (String p : fine) if ((boolean) m.invoke(null, p)) { System.out.println("FAIL flagged: " + p); fails++; }
    System.out.println(fails == 0 ? "PASS weakPin: " + weak.length + " weak PINs refused, " + fine.length + " good ones allowed" : fails + " FAILED");
    System.exit(fails);
  }
}

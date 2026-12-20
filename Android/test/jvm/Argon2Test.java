import java.lang.reflect.*;
import java.util.*;
public class Argon2Test {
  static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 0xff)); return s.toString(); }
  static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16); return b; }
  public static void main(String[] a) throws Exception {
    Class<?> c = Class.forName("app.privatenotes.Argon2");
    Method full = c.getDeclaredMethod("hash", byte[].class, byte[].class, byte[].class, byte[].class, int.class, int.class, int.class, int.class); full.setAccessible(true);
    Method simple = c.getDeclaredMethod("hash", byte[].class, byte[].class, int.class, int.class, int.class, int.class); simple.setAccessible(true);
    Class<?> bc = Class.forName("app.privatenotes.Argon2$Blake2b");
    Constructor<?> bk = bc.getDeclaredConstructor(int.class); bk.setAccessible(true);
    Method up = bc.getDeclaredMethod("update", byte[].class); up.setAccessible(true);
    Method dg = bc.getDeclaredMethod("digest"); dg.setAccessible(true);
    if (a[0].equals("rfc")) {
      byte[] P = new byte[32], S = new byte[16], K = new byte[8], X = new byte[12];
      Arrays.fill(P, (byte) 1); Arrays.fill(S, (byte) 2); Arrays.fill(K, (byte) 3); Arrays.fill(X, (byte) 4);
      System.out.println(hex((byte[]) full.invoke(null, P, S, K, X, 3, 32, 4, 32)));
    } else if (a[0].equals("blake")) {
      Object h = bk.newInstance(Integer.parseInt(a[1])); up.invoke(h, (Object) unhex(a[2])); System.out.println(hex((byte[]) dg.invoke(h)));
    } else if (a[0].equals("hash")) { // pwdhex salthex t m p len
      long t0 = System.nanoTime();
      byte[] r = (byte[]) simple.invoke(null, unhex(a[1]), unhex(a[2]), Integer.parseInt(a[3]), Integer.parseInt(a[4]), Integer.parseInt(a[5]), Integer.parseInt(a[6]));
      System.out.println(hex(r) + " " + (System.nanoTime() - t0) / 1_000_000);
    }
  }
}

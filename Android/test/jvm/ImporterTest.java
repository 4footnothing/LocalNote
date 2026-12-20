import java.io.File;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;

public class ImporterTest {
  public static void main(String[] a) throws Exception {
    Class<?> imp = Class.forName("app.privatenotes.Importer");
    Class<?> res = Class.forName("app.privatenotes.Importer$Result");
    Constructor<?> rc = res.getDeclaredConstructor(); rc.setAccessible(true);
    Method parse = imp.getDeclaredMethod("parseFile", String.class, byte[].class, res); parse.setAccessible(true);
    Method shared = imp.getDeclaredMethod("parseSharedText", String.class, String.class, res); shared.setAccessible(true);
    Method json = res.getDeclaredMethod("toJson"); json.setAccessible(true);
    File[] files = new File(a[0]).listFiles(); Arrays.sort(files);
    for (File f : files) {
      Object r = rc.newInstance();
      parse.invoke(null, f.getName(), Files.readAllBytes(f.toPath()), r);
      System.out.println("== " + f.getName() + "\n" + json.invoke(r));
    }
    Object r = rc.newInstance();
    shared.invoke(null, "Quick idea", "Remember to:\n- water plants\n- feed cat", r);
    System.out.println("== shared text\n" + json.invoke(r));
  }
}

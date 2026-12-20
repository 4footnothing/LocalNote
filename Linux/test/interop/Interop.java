package app.privatenotes;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import org.json.*;

/** Runs the Android app's own Java code so the Windows port can be checked against it byte for byte. */
public class Interop {
    static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x & 0xff)); return s.toString(); }
    static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16); return b; }
    static String sha(byte[] b) throws Exception { return hex(MessageDigest.getInstance("SHA-256").digest(b)).substring(0, 16); }

    public static void main(String[] a) throws Exception {
        switch (a[0]) {
            case "argon": // argon <pwhex> <salthex> <t> <mKiB> <p>
                System.out.println(hex(Argon2.hash(unhex(a[1]), unhex(a[2]), Integer.parseInt(a[3]), Integer.parseInt(a[4]), Integer.parseInt(a[5]), 32)));
                break;
            case "writepnt": { // writepnt <out> <pin>
                Map<String, byte[]> imgs = new LinkedHashMap<>();
                imgs.put("00112233aabbccdd", "fake-jpeg-from-android".getBytes(StandardCharsets.UTF_8));
                byte[] big = new byte[3 * 1024 * 1024 + 123]; new Random(7).nextBytes(big); // crosses chunk boundaries
                imgs.put("ffeeddccbbaa9988", big);
                try (OutputStream os = new BufferedOutputStream(new FileOutputStream(a[1]))) {
                    Transfer.write(os, a[2], a.length > 3 ? a[3] : null, Vault.ARGON, new SecureRandom(), "{\"device\":\"Galaxy test · Android 14\",\"theme\":\"dark\"}",
                        "{\"v\":1,\"notes\":[{\"id\":\"n1\",\"title\":\"From Android ✓\",\"html\":\"<div>héllo</div>\"}]}", "[{\"t\":1,\"e\":\"Unlocked\",\"d\":\"Galaxy\"}]",
                        new ArrayList<>(imgs.keySet()), imgs::get);
                }
                System.out.println("written");
                break;
            }
            case "readpnt": { // readpnt <in> <pin> [code]
                try (InputStream in = new BufferedInputStream(new FileInputStream(a[1]))) {
                    Transfer.read(in, a[2], a.length > 3 ? Transfer.normalizeCode(a[3]) : null, new Transfer.Sink() {
                        public void meta(String j) { System.out.println("meta " + j); }
                        public void data(String j) { System.out.println("data " + j); }
                        public void log(String j) { System.out.println("log " + j); }
                        public void image(String id, byte[] b) throws Exception { System.out.println("image " + id + " " + b.length + " " + sha(b)); }
                    });
                    System.out.println("read ok");
                } catch (Transfer.WrongPin e) { System.out.println("wrong pin"); }
                break;
            }
            case "import": { // import <dir>
                File[] files = new File(a[1]).listFiles(); Arrays.sort(files);
                for (File f : files) {
                    Importer.Result r = new Importer.Result();
                    Importer.parseFile(f.getName(), Files.readAllBytes(f.toPath()), r);
                    System.out.println("== " + f.getName()); System.out.println(r.toJson());
                }
                Importer.Result r = new Importer.Result();
                Importer.parseSharedText("Quick idea", "Remember to:\n- water plants\n- feed cat\n☐ call mum\n1. one\n# Head", r);
                System.out.println("== shared text"); System.out.println(r.toJson());
                break;
            }
            case "export": { // export <spec.json> <outdir>   writes the docx/txt/zip and lists the zip entries' hashes
                JSONObject spec = new JSONObject(new String(Files.readAllBytes(Paths.get(a[1])), StandardCharsets.UTF_8));
                Exporter.Output o = Exporter.build(spec, id -> ("img-" + id).getBytes(StandardCharsets.UTF_8));
                System.out.println("name " + o.name + " mime " + o.mime + " count " + o.count);
                Files.write(Paths.get(a[2], "java-" + o.name), o.bytes);
                break;
            }
        }
    }
}

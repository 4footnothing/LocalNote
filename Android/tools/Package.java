import java.io.*;
import java.util.*;
import java.util.zip.*;

/** Adds classes.dex to aapt2's output and 4-byte-aligns uncompressed entries (what zipalign does). Usage: base.apk classes.dex out.apk */
public class Package {
    static final long TIME = new GregorianCalendar(2026, 0, 1).getTimeInMillis(); // fixed, so the same source gives the same APK

    public static void main(String[] a) throws IOException {
        try (ZipFile src = new ZipFile(a[0]); Counting cnt = new Counting(new BufferedOutputStream(new FileOutputStream(a[2]))); ZipOutputStream z = new ZipOutputStream(cnt)) {
            for (ZipEntry e : Collections.list(src.entries())) {
                byte[] data;
                try (InputStream in = src.getInputStream(e)) { data = in.readAllBytes(); }
                add(z, cnt, e.getName(), data, e.getName().equals("resources.arsc") || e.getMethod() == ZipEntry.STORED);
            }
            try (InputStream in = new FileInputStream(a[1])) { add(z, cnt, "classes.dex", in.readAllBytes(), false); }
        }
        System.out.println("packaged " + a[2]);
    }

    static void add(ZipOutputStream z, Counting cnt, String name, byte[] data, boolean stored) throws IOException {
        ZipEntry e = new ZipEntry(name);
        e.setTime(TIME);
        if (stored) {
            CRC32 crc = new CRC32(); crc.update(data);
            e.setMethod(ZipEntry.STORED); e.setSize(data.length); e.setCompressedSize(data.length); e.setCrc(crc.getValue());
            long dataStart = cnt.count + 30 + name.getBytes("UTF-8").length;
            e.setExtra(new byte[(int) ((4 - dataStart % 4) % 4)]);
        }
        z.putNextEntry(e); // writes the local header straight through, so cnt.count is now where the data starts
        if (stored && cnt.count % 4 != 0) throw new IllegalStateException(name + " is not 4-byte aligned");
        z.write(data);
        z.closeEntry();
    }

    static final class Counting extends FilterOutputStream {
        long count;
        Counting(OutputStream out) { super(out); }
        @Override public void write(int b) throws IOException { out.write(b); count++; }
        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); count += len; }
    }
}

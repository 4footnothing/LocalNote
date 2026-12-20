package app.privatenotes;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The encrypted file used to move everything to another phone.
 *
 * Layout: header | chunk*
 *   header = "PNT1" | version(1) | kdfType(1) | pinLength(1) | iterations(4) | memoryKiB(4) | lanes(1) | salt(16) | noncePrefix(8)
 *   chunk  = final(1) | length(4) | AES-256-GCM ciphertext of up to 1 MiB
 *            iv = noncePrefix | chunkIndex(4), associated data = header | chunkIndex(4) | final(1)
 * The key is Argon2id(PIN, salt). Every chunk is authenticated, chunks can't be reordered or dropped,
 * and a missing final chunk (a cut-off file) is detected.
 *
 * Decrypted, the stream is "PNP1" followed by records: kind(1) | nameLength(2) | name | dataLength(8) | data,
 * ending with kind 0. Kind 5 (desktop backups) holds a video or sound clip: skipped here, the phone shows pictures only.
 * A backup (1.9.0, Windows 0.12.0, Linux 0.5.0) is this file with "backup":true in its meta; the restore keeps it.
 */
final class Transfer {
    static final byte[] MAGIC = {'P', 'N', 'T', '1'};
    private static final byte[] PAYLOAD_MAGIC = {'P', 'N', 'P', '1'};
    static final int KIND_END = 0, KIND_META = 1, KIND_DATA = 2, KIND_LOG = 3, KIND_IMAGE = 4;
    private static final int CHUNK = 1 << 20;
    private static final long MAX_RECORD = 64L << 20;

    /**
     * kdfType 3 (transfer code, since 1.7.0 / Windows 0.10.0 / Linux 0.3.0): key = Argon2id(PIN | 0x00 | code, salt), where the code
     * is 16 random Crockford base32 characters (80 bits) shown once on the sending device, so a copy of the file can't be guessed
     * offline whatever the PIN. Older versions reject such a file ("bad transfer header").
     */
    static final int KDF_ARGON2ID_CODE = 3;
    /** Files without a code: heavier than the vault's 64 MiB, still fine for phones (1.3+ read the settings from the header). */
    static final Vault.Kdf ARGON_TRANSFER = new Vault.Kdf(Vault.KDF_ARGON2ID, 4, 128 * 1024, 4, Vault.PIN_LENGTH);
    /** Backups (1.9.0): kept for months, so twice the transfer's work per guess, in the same memory a phone is known to manage. */
    static final Vault.Kdf ARGON_BACKUP = new Vault.Kdf(Vault.KDF_ARGON2ID, 8, 128 * 1024, 4, Vault.PIN_LENGTH);
    private static final String CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32: no I, L, O, U
    private static final int CODE_LENGTH = 16;

    /** A new transfer code: 16 characters, 5 random bits each (80 bits). */
    static String newCode(SecureRandom rnd) {
        byte[] b = new byte[CODE_LENGTH];
        rnd.nextBytes(b);
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(CODE_ALPHABET.charAt(x & 31)); // 256 is a multiple of 32: no bias
        return sb.toString();
    }

    /** Typed code → canonical form, forgiving case, spaces, dashes and O/0, I/L/1 mix-ups; null if it can't be a code. */
    static String normalizeCode(String s) {
        if (s == null) return null;
        StringBuilder sb = new StringBuilder();
        for (char c0 : s.toUpperCase(java.util.Locale.ROOT).toCharArray()) {
            char c = c0 == 'O' ? '0' : (c0 == 'I' || c0 == 'L') ? '1' : c0;
            if (c == ' ' || c == '-') continue;
            if (CODE_ALPHABET.indexOf(c) < 0) return null;
            sb.append(c);
        }
        return sb.length() == CODE_LENGTH ? sb.toString() : null;
    }

    static String formatCode(String c) { return c.substring(0, 4) + "-" + c.substring(4, 8) + "-" + c.substring(8, 12) + "-" + c.substring(12, 16); }

    private static byte[] key(String pin, String code, byte[] salt, Vault.Kdf kdf) throws Exception {
        if (kdf.type != KDF_ARGON2ID_CODE) return Vault.derive(pin, salt, kdf);
        if (code == null) throw new IOException("this transfer file needs its transfer code");
        byte[] pw = (pin + "\0" + code).getBytes(StandardCharsets.UTF_8);
        try { return Argon2.hash(pw, salt, kdf.iterations, kdf.memKiB, kdf.lanes, 32); }
        finally { Arrays.fill(pw, (byte) 0); }
    }

    interface ImageReader { byte[] get(String id) throws Exception; }

    interface Sink {
        void meta(String json) throws Exception;
        void data(String json) throws Exception;
        void log(String json) throws Exception;
        void image(String id, byte[] bytes) throws Exception;
    }

    /** Header fields, readable without the PIN (used to show the restore screen). */
    static final class Header {
        byte[] raw; int kdfType, pinLength, iterations, memKiB, lanes; byte[] salt, noncePrefix;
        Vault.Kdf kdf() { return new Vault.Kdf(kdfType, iterations, memKiB, lanes, pinLength); }
        boolean needsCode() { return kdfType == KDF_ARGON2ID_CODE; }
    }

    // ------------------------------------------------------------------ writing

    static void write(OutputStream out, String pin, Vault.Kdf kdf, SecureRandom rnd, String meta, String data, String log,
                      List<String> imageIds, ImageReader images) throws Exception {
        write(out, pin, null, kdf, rnd, meta, data, log, imageIds, images);
    }

    /** code: null for a PIN-only file, else a newCode() (the file then needs PIN and code). */
    static void write(OutputStream out, String pin, String code, Vault.Kdf kdf, SecureRandom rnd, String meta, String data, String log,
                      List<String> imageIds, ImageReader images) throws Exception {
        if (code != null) kdf = new Vault.Kdf(KDF_ARGON2ID_CODE, kdf.iterations, kdf.memKiB, kdf.lanes, kdf.pinLength);
        byte[] salt = new byte[16], prefix = new byte[8];
        rnd.nextBytes(salt);
        rnd.nextBytes(prefix);
        ByteArrayOutputStream hb = new ByteArrayOutputStream();
        DataOutputStream h = new DataOutputStream(hb);
        h.write(MAGIC); h.writeByte(1); h.writeByte(kdf.type); h.writeByte(kdf.pinLength);
        h.writeInt(kdf.iterations); h.writeInt(kdf.memKiB); h.writeByte(kdf.lanes); h.write(salt); h.write(prefix);
        h.flush();
        byte[] header = hb.toByteArray();
        byte[] key = key(pin, code, salt, kdf);
        out.write(header);
        ChunkWriter cw = new ChunkWriter(out, key, header, prefix);
        try {
            DataOutputStream p = new DataOutputStream(cw);
            p.write(PAYLOAD_MAGIC);
            record(p, KIND_META, "meta", meta.getBytes(StandardCharsets.UTF_8));
            record(p, KIND_DATA, "data", data.getBytes(StandardCharsets.UTF_8));
            record(p, KIND_LOG, "log", log.getBytes(StandardCharsets.UTF_8));
            for (String id : imageIds) {
                byte[] img = images.get(id);
                if (img != null) record(p, KIND_IMAGE, id, img);
            }
            p.writeByte(KIND_END);
            p.flush();
            cw.finish();
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void record(DataOutputStream p, int kind, String name, byte[] data) throws IOException {
        byte[] n = name.getBytes(StandardCharsets.UTF_8);
        p.writeByte(kind);
        p.writeShort(n.length);
        p.write(n);
        p.writeLong(data.length);
        p.write(data);
    }

    private static final class ChunkWriter extends OutputStream {
        private final OutputStream out;
        private final byte[] key, header, prefix;
        private final byte[] buf = new byte[CHUNK];
        private int len, index;

        ChunkWriter(OutputStream out, byte[] key, byte[] header, byte[] prefix) {
            this.out = out; this.key = key; this.header = header; this.prefix = prefix;
        }

        @Override public void write(int b) throws IOException {
            if (len == CHUNK) emit(false);
            buf[len++] = (byte) b;
        }

        @Override public void write(byte[] b, int off, int n) throws IOException {
            while (n > 0) {
                if (len == CHUNK) emit(false);
                int k = Math.min(n, CHUNK - len);
                System.arraycopy(b, off, buf, len, k);
                len += k; off += k; n -= k;
            }
        }

        void finish() throws IOException { emit(true); out.flush(); Arrays.fill(buf, (byte) 0); }

        private void emit(boolean last) throws IOException {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv(prefix, index)));
                c.updateAAD(aad(header, index, last));
                byte[] ct = c.doFinal(buf, 0, len);
                DataOutputStream d = new DataOutputStream(out);
                d.writeByte(last ? 1 : 0);
                d.writeInt(ct.length);
                d.write(ct);
                index++;
                len = 0;
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                throw new IOException(e);
            }
        }
    }

    // ------------------------------------------------------------------ reading

    static Header readHeader(InputStream in) throws IOException {
        DataInputStream d = new DataInputStream(in);
        byte[] raw = new byte[4 + 1 + 1 + 1 + 4 + 4 + 1 + 16 + 8];
        d.readFully(raw);
        if (!Arrays.equals(Arrays.copyOf(raw, 4), MAGIC)) throw new IOException("not a transfer file");
        if (raw[4] != 1) throw new IOException("made by a newer version of LocalNote");
        java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(raw, 5, raw.length - 5);
        Header h = new Header();
        h.raw = raw;
        h.kdfType = b.get(); h.pinLength = b.get(); h.iterations = b.getInt(); h.memKiB = b.getInt(); h.lanes = b.get();
        h.salt = new byte[16]; b.get(h.salt);
        h.noncePrefix = new byte[8]; b.get(h.noncePrefix);
        if ((h.kdfType != Vault.KDF_ARGON2ID && h.kdfType != KDF_ARGON2ID_CODE) || h.iterations < 1 || h.iterations > 20 || h.memKiB < 8192 || h.memKiB > 1 << 20
                || h.lanes < 1 || h.lanes > 16 || h.pinLength < 4 || h.pinLength > 16) throw new IOException("bad transfer header");
        return h;
    }

    /** Decrypts and hands every record to the sink. Throws WrongPinException if the PIN doesn't open the file. */
    static void read(InputStream in, String pin, Sink sink) throws Exception { read(in, pin, null, sink); }

    static void read(InputStream in, String pin, String code, Sink sink) throws Exception {
        Header h = readHeader(in);
        byte[] key = key(pin, code, h.salt, h.kdf());
        try {
            ChunkReader cr = new ChunkReader(in, key, h.raw, h.noncePrefix);
            DataInputStream p = new DataInputStream(cr);
            byte[] magic = new byte[4];
            p.readFully(magic);
            if (!Arrays.equals(magic, PAYLOAD_MAGIC)) throw new IOException("bad payload");
            while (true) {
                int kind = p.readUnsignedByte();
                if (kind == KIND_END) break;
                byte[] n = new byte[p.readUnsignedShort()];
                p.readFully(n);
                long size = p.readLong();
                if (size < 0) throw new IOException("bad record");
                if (kind > KIND_IMAGE) { // unknown, e.g. a desktop backup's video/sound clips (kind 5, up to 128 MiB): skipped unread
                    while (size > 0) { long k = p.skip(size); if (k <= 0) throw new IOException("the transfer file is incomplete"); size -= k; }
                    continue;
                }
                if (size > MAX_RECORD) throw new IOException("bad record");
                byte[] data = new byte[(int) size];
                p.readFully(data);
                String name = new String(n, StandardCharsets.UTF_8);
                switch (kind) {
                    case KIND_META: sink.meta(new String(data, StandardCharsets.UTF_8)); break;
                    case KIND_DATA: sink.data(new String(data, StandardCharsets.UTF_8)); break;
                    case KIND_LOG: sink.log(new String(data, StandardCharsets.UTF_8)); break;
                    case KIND_IMAGE: sink.image(name, data); break;
                }
            }
            cr.expectEnd();
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static final class ChunkReader extends InputStream {
        private final DataInputStream in;
        private final byte[] key, header, prefix;
        private byte[] plain = new byte[0];
        private int pos, index;
        private boolean finished;

        ChunkReader(InputStream in, byte[] key, byte[] header, byte[] prefix) {
            this.in = new DataInputStream(in); this.key = key; this.header = header; this.prefix = prefix;
        }

        private boolean fill() throws IOException {
            while (pos >= plain.length) {
                if (finished) return false;
                int flag;
                try { flag = in.readUnsignedByte(); } catch (EOFException e) { throw new IOException("the transfer file is incomplete"); }
                int len = in.readInt();
                if (len < 16 || len > CHUNK + 16 || (flag != 0 && flag != 1)) throw new IOException("damaged transfer file");
                byte[] ct = new byte[len];
                in.readFully(ct);
                try {
                    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                    c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv(prefix, index)));
                    c.updateAAD(aad(header, index, flag == 1));
                    plain = c.doFinal(ct);
                } catch (javax.crypto.BadPaddingException e) { // includes AEADBadTagException
                    if (index == 0) throw new WrongPin();
                    throw new IOException("damaged transfer file");
                } catch (Exception e) {
                    throw new IOException(e);
                }
                pos = 0;
                index++;
                finished = flag == 1;
            }
            return true;
        }

        @Override public int read() throws IOException {
            if (!fill()) return -1;
            return plain[pos++] & 0xff;
        }

        @Override public int read(byte[] b, int off, int n) throws IOException {
            if (n == 0) return 0;
            if (!fill()) return -1;
            int k = Math.min(n, plain.length - pos);
            System.arraycopy(plain, pos, b, off, k);
            pos += k;
            return k;
        }

        void expectEnd() throws IOException {
            if (pos < plain.length || fill()) throw new IOException("unexpected data after the end");
            if (!finished) throw new IOException("the transfer file is incomplete");
        }
    }

    /** Signals a wrong PIN from inside the stream (IOException so it passes through DataInputStream). */
    static final class WrongPin extends IOException {
        WrongPin() { super("wrong PIN"); }
    }

    private static byte[] iv(byte[] prefix, int index) {
        byte[] iv = Arrays.copyOf(prefix, 12);
        iv[8] = (byte) (index >>> 24); iv[9] = (byte) (index >>> 16); iv[10] = (byte) (index >>> 8); iv[11] = (byte) index;
        return iv;
    }

    private static byte[] aad(byte[] header, int index, boolean last) {
        byte[] a = Arrays.copyOf(header, header.length + 5);
        int o = header.length;
        a[o] = (byte) (index >>> 24); a[o + 1] = (byte) (index >>> 16); a[o + 2] = (byte) (index >>> 8); a[o + 3] = (byte) index;
        a[o + 4] = (byte) (last ? 1 : 0);
        return a;
    }
}

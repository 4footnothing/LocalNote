package app.privatenotes;

import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Matrix;
import android.media.ExifInterface;
import android.net.Uri;
import android.os.Build;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypted note storage.
 *
 * File layout (vault.bin):
 *   "PNV1" | version(1) | keystoreMode(1) | iterations(4) | salt(16) | wrapLen(2) | wrappedKey | iv(12) | body
 *
 * - A random 256-bit data key encrypts the notes (AES-256-GCM, header used as associated data).
 * - The data key is encrypted with a key derived from the PIN (Argon2id t=3, 64 MiB, 4 lanes; vaults from before 1.3
 *   used PBKDF2-HMAC-SHA256 and a 6-digit PIN and are upgraded at unlock), and that result is encrypted again by a
 *   non-exportable key in this phone's Android Keystore. (The v2 header with the KDF settings is described at buildHeader.)
 * So the file is useless off this phone, and on this phone it still needs the PIN.
 */
public final class Vault {
    private static final byte[] MAGIC = {'P', 'N', 'V', '1'};
    private static final String KS_ALIAS = "private_notes_master_v1";
    private static final String LOG_ALIAS = "private_notes_log_v1";
    private static final byte[] IMG_MAGIC = {'P', 'N', 'I', '1'};
    private static final byte[] LOG_MAGIC = {'P', 'N', 'L', '1'};
    private static final byte[] DURESS_MAGIC = {'P', 'N', 'D', '1'};
    private static final int MAX_LOG = 300;
    private static final int LEGACY_ITERATIONS = 120_000;         // v1 vaults (PBKDF2, 6-digit PIN)
    static final int PIN_LENGTH = 10;
    static final int KDF_PBKDF2 = 1, KDF_ARGON2ID = 2;
    // Argon2id cost for new vaults: 64 MiB of memory, 3 passes, 4 lanes (RFC 9106 second recommended setting).
    static final int ARGON_T = 3, ARGON_M_KIB = 65536, ARGON_P = 4;
    private static final int FREE_ATTEMPTS = 5;
    private static final long BASE_LOCKOUT_MS = 30_000L;
    private static final long MAX_LOCKOUT_MS = 15 * 60_000L;

    private final MainActivity activity;
    private final SharedPreferences prefs;
    private final File file;
    private final File tmp;
    private final File imgDir;
    private final File logFile;      // pending: events logged while locked, under a keystore key that needs no PIN
    private final File mainLogFile;  // the real log, encrypted with the data key (needs the PIN)
    private final File duressFile;   // the emergency erase PIN's check value, if one is set
    private final File transferDir;
    private File transferFile;      // encrypted transfer package being sent from this phone
    private boolean transferIsBackup, restoredBackup;
    private Uri restoreUri;          // transfer package picked on a new phone
    private Transfer.Header restoreHeader;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final SecureRandom random = new SecureRandom();

    // Held only while unlocked.
    private byte[] dataKey;
    private byte[] header;
    // Notes read from imported files, held in memory until the page takes them (after unlock).
    private volatile String pendingImport;
    private Exporter.Output pendingExport;

    /** How the PIN is stretched into a key. Stored in the vault header. */
    static final class Kdf {
        final int type, iterations, memKiB, lanes, pinLength;
        Kdf(int type, int iterations, int memKiB, int lanes, int pinLength) {
            this.type = type; this.iterations = iterations; this.memKiB = memKiB; this.lanes = lanes; this.pinLength = pinLength;
        }
        boolean legacy() { return type != KDF_ARGON2ID || pinLength != PIN_LENGTH; }
    }
    static final Kdf ARGON = new Kdf(KDF_ARGON2ID, ARGON_T, ARGON_M_KIB, ARGON_P, PIN_LENGTH);

    private static final class Parsed {
        byte[] header; int mode; Kdf kdf; byte[] salt; byte[] wrapped; byte[] iv; byte[] body;
    }

    private static final class Wrapped {
        int mode; byte[] blob;
    }

    Vault(MainActivity activity) {
        this.activity = activity;
        this.prefs = activity.getSharedPreferences("app", Context.MODE_PRIVATE);
        this.file = new File(activity.getFilesDir(), "vault.bin");
        this.tmp = new File(activity.getFilesDir(), "vault.tmp");
        this.imgDir = new File(activity.getFilesDir(), "images");
        this.logFile = new File(activity.getFilesDir(), "log.bin");
        this.mainLogFile = new File(activity.getFilesDir(), "logmain.bin");
        this.duressFile = new File(activity.getFilesDir(), "duress.bin");
        this.transferDir = new File(activity.getCacheDir(), "transfer");
        deleteTransferFiles();
    }

    // ---------------------------------------------------------------- bridge

    @JavascriptInterface
    public void call(final String id, final String method, final String arg) {
        worker.execute(() -> {
            String result;
            try {
                result = dispatch(method, arg == null ? "" : arg).toString();
            } catch (java.security.GeneralSecurityException | IllegalStateException t) {
                result = "{\"ok\":false,\"error\":\"keystore\"}"; // the Android Keystore refused (see wrap)
            } catch (Throwable t) {
                result = "{\"ok\":false,\"error\":\"internal\"}";
            }
            activity.deliver(id, result);
        });
    }

    @JavascriptInterface
    public String getTheme() { return themePref(); }

    /** Text copied or cut in the page: put on the clipboard marked sensitive, and cleared after a minute or on lock. */
    @JavascriptInterface
    public void copyText(String text) { activity.copyText(text); }

    @JavascriptInterface
    public void setTheme(String t) {
        if (!"light".equals(t) && !"dark".equals(t) && !"system".equals(t)) return;
        prefs.edit().putString("theme", t).apply();
        if (activity != null) activity.applyTheme(t);
    }

    @JavascriptInterface
    public boolean isSystemDark() { return activity.sysDark(); }

    @JavascriptInterface
    public void pickFiles() { activity.pickFiles(); }

    @JavascriptInterface
    public void pickImages() { activity.pickImages(); }

    @JavascriptInterface
    public void pickTransfer() { activity.pickTransferFile(); }

    @JavascriptInterface
    public void setTransferMode(boolean on) { activity.setTransferMode(on); }

    /** Reads shared or picked files right away (while access is granted) and parses them in memory. */
    void importItems(final List<Uri> uris, final String text, final String subject) {
        final ContentResolver cr = activity.getContentResolver();
        worker.execute(() -> {
            Importer.Result r = new Importer.Result();
            for (Uri u : uris) {
                String name = displayName(cr, u);
                try {
                    byte[] data = readLimited(cr, u);
                    if (data == null) r.skipped.add(name + " — too large");
                    else Importer.parseFile(name, data, r);
                } catch (Exception e) {
                    r.skipped.add(name + " — couldn't be opened");
                }
            }
            if (uris.isEmpty() && text != null && !text.trim().isEmpty()) Importer.parseSharedText(subject, text, r);
            if (r.notes.isEmpty() && r.skipped.isEmpty()) return;
            pendingImport = r.toJson();
            activity.notifyImport();
        });
    }

    private static String displayName(ContentResolver cr, Uri u) {
        String name = null;
        try {
            Cursor c = cr.query(u, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null);
            if (c != null) {
                try { if (c.moveToFirst()) name = c.getString(0); } finally { c.close(); }
            }
        } catch (Exception ignored) { }
        if (name == null) name = u.getLastPathSegment();
        return name == null ? "file" : name;
    }

    private static byte[] readLimited(ContentResolver cr, Uri u) throws IOException {
        InputStream in = cr.openInputStream(u);
        if (in == null) throw new IOException("no stream");
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                bo.write(buf, 0, n);
                if (bo.size() > Importer.MAX_FILE_BYTES) return null;
            }
            return bo.toByteArray();
        } finally {
            in.close();
        }
    }

    String themePref() { return prefs.getString("theme", "system"); }

    void lockAsync() {
        worker.execute(this::lockNow);
    }

    private void lockNow() {
        if (dataKey != null) Arrays.fill(dataKey, (byte) 0);
        dataKey = null;
        header = null;
        deleteTransferFiles();
        if (activity != null) activity.setTransferMode(false);
    }

    private void deleteTransferFiles() {
        File[] fs = transferDir == null ? null : transferDir.listFiles();
        if (fs != null) for (File f : fs) //noinspection ResultOfMethodCallIgnored
            f.delete();
        transferFile = null;
    }

    private JSONObject dispatch(String method, String arg) throws Exception {
        switch (method) {
            case "status": {
                int pinLength = PIN_LENGTH;
                boolean legacy = false;
                if (file.exists()) {
                    try { Parsed hp = parse(readAll(file)); pinLength = hp.kdf.pinLength; legacy = hp.kdf.legacy(); } catch (Exception ignored) { }
                }
                return ok().put("setup", file.exists()).put("wait", waitSeconds()).put("unlocked", dataKey != null)
                        .put("pinLength", pinLength).put("legacy", legacy).put("newPinLength", PIN_LENGTH);
            }
            case "setup": {
                JSONObject a = new JSONObject(arg);
                String pin = a.getString("pin");
                if (!validNewPin(pin)) return err("bad_pin");
                if (weakPin(pin)) return err("weak_pin");
                if (file.exists()) return err("exists");
                create(pin, a.getString("data").getBytes(StandardCharsets.UTF_8), null, "PIN created");
                return ok();
            }
            case "unlock":
                return unlock(arg);
            case "verify":
                return verify(arg);
            case "save":
                if (dataKey == null || header == null) return err("locked");
                writeBody(arg.getBytes(StandardCharsets.UTF_8));
                return ok();
            case "changePin": {
                JSONObject a = new JSONObject(arg);
                return changePin(a.getString("old"), a.getString("pin"));
            }
            case "upgradePin":
                return upgradePin(arg);
            case "prepareTransfer":
                return prepareTransfer(arg);
            case "usbSend": {
                if (dataKey == null) return err("locked");
                if (transferFile == null || !transferFile.exists()) return err("no_package");
                String status = activity.usbSend(new File[]{apkFile(), transferFile}, new String[]{apkName(), transferName()});
                if ("ok".equals(status)) log("Copied to another phone over USB");
                return "ok".equals(status) ? ok() : err(status);
            }
            case "saveTransfer":
                if (dataKey == null) return err("locked");
                if (transferFile == null || !transferFile.exists()) return err("no_package");
                activity.pickFolder();
                return ok();
            case "endTransfer":
                deleteTransferFiles();
                if (activity != null) activity.setTransferMode(false);
                return ok();
            case "restoreTransfer":
                return restoreTransfer(arg);
            case "lock":
                lockNow();
                return ok();
            case "erase":
                erase();
                return ok();
            case "setDuress": {
                JSONObject a = new JSONObject(arg);
                return setDuress(a.optString("pin", null), a.optString("duress", null));
            }
            case "clearDuress":
                if (dataKey == null) return err("locked");
                if (duressFile.exists() && duressFile.delete()) log("Emergency erase PIN turned off");
                return ok();
            case "takeImport": {
                if (dataKey == null) return err("locked");
                String p = pendingImport;
                pendingImport = null;
                return ok().put("import", p == null ? "" : p);
            }
            case "info": {
                long imgBytes = 0; int imgCount = 0;
                File[] imgs = imgDir.listFiles();
                if (imgs != null) for (File f : imgs) if (f.getName().endsWith(".bin")) { imgBytes += f.length(); imgCount++; }
                Kdf cur = null;
                try { if (header != null) cur = parse(readAll(file)).kdf; } catch (Exception ignored) { }
                return ok().put("bytes", file.length()).put("hardware", header != null && header[5] == 1)
                        .put("kdf", cur == null ? "" : cur.type == KDF_ARGON2ID ? "Argon2id" : "PBKDF2")
                        .put("imgBytes", imgBytes).put("imgCount", imgCount).put("device", device()).put("duress", duressFile.exists());
            }
            case "getImage": {
                if (dataKey == null) return err("locked");
                byte[] img = readImage(arg);
                String mime = (img.length > 1 && (img[0] & 0xff) == 0x89 && img[1] == 'P') ? "image/png" : "image/jpeg";
                return ok().put("data", "data:" + mime + ";base64," + Base64.getEncoder().encodeToString(img));
            }
            case "imageInfo": {
                if (dataKey == null) return err("locked");
                StringBuilder sb = new StringBuilder("{");
                File[] imgs = imgDir.listFiles();
                if (imgs != null) for (File f : imgs) {
                    String n = f.getName();
                    if (!n.endsWith(".bin")) continue;
                    if (sb.length() > 1) sb.append(',');
                    sb.append('"').append(n.substring(0, n.length() - 4)).append("\":").append(f.length());
                }
                return ok().put("sizes", sb.append('}').toString());
            }
            case "gcImages": {
                // Deletes image files that no page refers to any more. The page sends every id still in use.
                if (dataKey == null) return err("locked");
                Set<String> keep = new HashSet<>();
                for (String id : arg.split(",")) if (validImageId(id.trim())) keep.add(id.trim());
                int deleted = 0;
                File[] imgs = imgDir.listFiles();
                long cutoff = System.currentTimeMillis() - 10 * 60_000L; // never touch images added in the last 10 minutes
                if (imgs != null) for (File f : imgs) {
                    String n = f.getName();
                    if (!n.endsWith(".bin")) continue;
                    if (!keep.contains(n.substring(0, n.length() - 4)) && f.lastModified() < cutoff && f.delete()) deleted++;
                }
                return ok().put("deleted", deleted);
            }
            case "getLog":
                if (dataKey == null) return err("locked");
                return ok().put("log", allLog().toString());
            case "clearLog":
                if (dataKey == null) return err("locked");
                writeMainLog(new JSONArray());
                //noinspection ResultOfMethodCallIgnored
                logFile.delete();
                log("Activity log cleared");
                return ok();
            case "logEvent": {
                if (dataKey == null) return err("locked");
                String e = arg.replaceAll("[\\x00-\\x1f]", " ").trim();
                if (!e.isEmpty()) log(e.length() > 100 ? e.substring(0, 100) : e);
                return ok();
            }
            case "export": {
                if (dataKey == null) return err("locked");
                pendingExport = Exporter.build(new JSONObject(arg), this::readImage);
                activity.saveFile(pendingExport.name, pendingExport.mime);
                return ok().put("name", pendingExport.name);
            }
            case "printPdf": {
                if (dataKey == null) return err("locked");
                JSONObject a = new JSONObject(arg);
                activity.printHtml(Exporter.safeName(a.getString("title")), a.getString("html"));
                log("PDF export opened (" + a.optInt("count", 1) + (a.optInt("count", 1) == 1 ? " page)" : " pages)"));
                return ok();
            }
            default:
                return err("unknown");
        }
    }

    // ---------------------------------------------------------------- operations

    /** Creates a new vault. key may be given (restoring a transfer, whose images already use it). */
    private void create(String pin, byte[] plain, byte[] givenKey, String logEvent) throws Exception {
        byte[] key = givenKey != null ? givenKey.clone() : randomBytes(32);
        try { deleteKeystoreKey(); } catch (Exception ignored) { }
        lockNow();
        byte[] salt = randomBytes(16);
        Wrapped w = wrap(pin, salt, ARGON, key);
        dataKey = key;
        header = buildHeader(salt, ARGON, w);
        writeBody(plain);
        resetFailures();
        if (logEvent != null) log(logEvent);
    }

    private JSONObject unlock(String pin) throws Exception {
        if (!validPin(pin)) return err("bad_pin");
        if (!file.exists()) return err("no_vault");
        Parsed p = parse(readAll(file));
        if (pin.length() != p.kdf.pinLength) return err("bad_pin");
        if (isDuress(pin)) { duressWipe(); return err("reset"); } // checked first, even during a wrong-PIN wait (someone may have run one up first)
        long wait = waitSeconds();
        if (wait > 0) return err("locked_out").put("wait", wait);
        byte[] inner;
        try {
            inner = p.mode == 1 ? keystoreDecrypt(p.wrapped) : p.wrapped;
        } catch (Exception e) {
            return err("keystore");
        }
        byte[] key;
        try {
            key = unwrap(pin, p.salt, p.kdf, inner);
        } catch (BadPaddingException e) {
            return failure();
        }
        byte[] plain = decryptBody(key, p);
        lockNow();
        dataKey = key;
        header = p.header;
        try { finishRotation(); } catch (Exception ignored) { } // completes or discards a key rotation interrupted by a crash
        resetFailures();
        log("Unlocked");
        return ok().put("data", new String(plain, StandardCharsets.UTF_8)).put("upgrade", p.kdf.legacy());
    }

    private JSONObject verify(String pin) throws Exception {
        if (dataKey == null) return err("locked");
        if (!validPin(pin)) return err("bad_pin");
        long wait = waitSeconds();
        if (wait > 0) return err("locked_out").put("wait", wait);
        Parsed p = parse(readAll(file));
        if (pin.length() != p.kdf.pinLength) return failure();
        byte[] inner = p.mode == 1 ? keystoreDecrypt(p.wrapped) : p.wrapped;
        try {
            byte[] k = unwrap(pin, p.salt, p.kdf, inner);
            if (!MessageDigest.isEqual(k, dataKey)) return failure();
        } catch (BadPaddingException e) {
            return failure();
        }
        resetFailures();
        return ok();
    }

    private JSONObject changePin(String oldPin, String newPin) throws Exception {
        if (dataKey == null) return err("locked");
        if (!validPin(oldPin) || !validNewPin(newPin)) return err("bad_pin");
        if (weakPin(newPin)) return err("weak_pin");
        JSONObject v = verify(oldPin);
        if (!v.optBoolean("ok")) return v;
        rewrap(newPin);
        log("PIN changed");
        boolean duressOff = duressFile.exists() && duressFile.delete(); // it could now be a typo away from the new PIN
        return ok().put("duressOff", duressOff);
    }

    /**
     * One-time security upgrade for vaults made before v1.3 (PBKDF2 + 6-digit PIN).
     * Only allowed straight after unlocking such a vault. The notes and images keep the same data key;
     * only the way that key is locked changes. The old file is replaced atomically, so an interruption
     * leaves the previous version intact.
     */
    private JSONObject upgradePin(String newPin) throws Exception {
        if (dataKey == null) return err("locked");
        if (!validNewPin(newPin)) return err("bad_pin");
        if (weakPin(newPin)) return err("weak_pin");
        Parsed p = parse(readAll(file));
        if (!p.kdf.legacy()) return err("not_needed");
        rewrap(newPin);
        //noinspection ResultOfMethodCallIgnored
        duressFile.delete();
        log("Security upgraded: Argon2id and a 10-digit PIN");
        return ok();
    }

    /** Re-locks the current data key with a new PIN (Argon2id) and rewrites the vault with the new header. */
    /**
     * Locks the vault with a new PIN and a new data key (1.8.0; before, the same key was re-wrapped, so an old copy of vault.bin
     * plus the old PIN still opened the current pictures, log and notes). Crash-safe, as on the desktop: every picture and the
     * log are first written under the new key as "*.new" beside the originals; vault.bin is then replaced in one rename (the
     * switch, in writeBody); only then do the .new files move into place. finishRotation at each unlock completes or discards an
     * interrupted rotation, whichever matches the key now in vault.bin.
     */
    private void rewrap(String newPin) throws Exception {
        Parsed p = parse(readAll(file));
        byte[] plain = decryptBody(dataKey, p);
        byte[] newKey = randomBytes(32), oldKey = dataKey, oldHeader = header;
        boolean switched = false;
        try {
            deleteTransferFiles(); // made under the old key
            File[] imgs = imgDir.listFiles();
            if (imgs != null) for (File f : imgs) {
                String n = f.getName();
                if (!n.endsWith(".bin") || !validImageId(n.substring(0, n.length() - 4))) continue;
                byte[] all = readAll(f), magic = Arrays.copyOf(all, 4), aad = concat(magic, n.substring(0, n.length() - 4).getBytes(StandardCharsets.US_ASCII));
                byte[] img = gcm(Cipher.DECRYPT_MODE, oldKey, Arrays.copyOfRange(all, 4, 16), aad, all, 16, all.length - 16);
                byte[] iv = randomBytes(12);
                try { writeAtomic(new File(f.getPath() + ".new"), concat(concat(magic, iv), gcm(Cipher.ENCRYPT_MODE, newKey, iv, aad, img, 0, img.length))); }
                finally { Arrays.fill(img, (byte) 0); }
            }
            writeLogWith(newKey, new File(mainLogFile.getPath() + ".new"), readMainLog());
            byte[] salt = randomBytes(16);
            header = buildHeader(salt, ARGON, wrap(newPin, salt, ARGON, newKey));
            dataKey = newKey;
            writeBody(plain); // the switch
            switched = true;
            Arrays.fill(oldKey, (byte) 0);
        } catch (Exception e) {
            if (!switched) { dataKey = oldKey; header = oldHeader; Arrays.fill(newKey, (byte) 0); finishRotation(); }
            throw e;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
        finishRotation();
    }

    private static byte[] gcm(int mode, byte[] key, byte[] iv, byte[] aad, byte[] data, int off, int len) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        return c.doFinal(data, off, len);
    }

    private static void writeAtomic(File target, byte[] content) throws IOException {
        File t = new File(target.getPath() + ".tmp");
        FileOutputStream fo = new FileOutputStream(t);
        try { fo.write(content); fo.getFD().sync(); } finally { fo.close(); }
        if (!t.renameTo(target)) throw new IOException("rename failed");
    }

    /** Moves into place every "*.new" file that opens with the current key and deletes the rest. Needs unlock. */
    private void finishRotation() {
        List<File> pending = new ArrayList<>();
        File[] imgs = imgDir.listFiles();
        if (imgs != null) for (File f : imgs) if (f.getName().endsWith(".bin.new")) pending.add(f);
        File logNew = new File(mainLogFile.getPath() + ".new");
        if (logNew.exists()) pending.add(logNew);
        for (File nf : pending) {
            File target = new File(nf.getPath().substring(0, nf.getPath().length() - 4));
            boolean opens = false;
            try {
                byte[] all = readAll(nf);
                boolean isLog = nf.equals(logNew);
                String id = target.getName().endsWith(".bin") ? target.getName().substring(0, target.getName().length() - 4) : "";
                byte[] aad = isLog ? LOG_MAGIC : concat(Arrays.copyOf(all, 4), id.getBytes(StandardCharsets.US_ASCII));
                if (all.length >= 32 && (isLog || validImageId(id))) { Arrays.fill(gcm(Cipher.DECRYPT_MODE, dataKey, Arrays.copyOfRange(all, 4, 16), aad, all, 16, all.length - 16), (byte) 0); opens = true; }
            } catch (Exception ignored) { }
            if (opens) { if (!nf.renameTo(target)) //noinspection ResultOfMethodCallIgnored
                nf.delete(); }
            else //noinspection ResultOfMethodCallIgnored
                nf.delete();
        }
    }

    // ---------------------------------------------------------------- transfer to another phone

    private File apkFile() { return new File(activity.getApplicationInfo().sourceDir); }

    private static String apkName() { return "LocalNote (install).apk"; }

    private String transferName() {
        return (transferIsBackup ? "LocalNote backup " : "Private Notes transfer ") + new java.text.SimpleDateFormat("yyyy-MM-dd HHmm", Locale.ROOT).format(new java.util.Date()) + ".pnt";
    }

    /** Checks the PIN again, then writes everything into one encrypted transfer file in the app's cache. */
    /** arg: {"pin":"…","code":true,"backup":false} (or just the PIN). With code, a new transfer code is mixed into the key and returned once; it isn't kept. */
    /** A backup is the same file kept for later: heavier KDF, a different name, and the restore keeps it. Read back and checked before it's offered. */
    private JSONObject prepareTransfer(String arg) throws Exception {
        if (dataKey == null) return err("locked");
        String pin = arg; boolean useCode = false, backup = false;
        if (arg.startsWith("{")) { JSONObject a = new JSONObject(arg); pin = a.optString("pin", ""); useCode = a.optBoolean("code"); backup = a.optBoolean("backup"); }
        String code = useCode ? Transfer.newCode(random) : null;
        JSONObject v = verify(pin);
        if (!v.optBoolean("ok")) return v;
        Parsed p = parse(readAll(file));
        if (p.kdf.legacy()) return err("upgrade_first");
        byte[] plain = decryptBody(dataKey, p);
        List<String> ids = new ArrayList<>();
        File[] imgs = imgDir.listFiles();
        if (imgs != null) for (File f : imgs) {
            String n = f.getName();
            if (n.endsWith(".bin") && validImageId(n.substring(0, n.length() - 4))) ids.add(n.substring(0, n.length() - 4));
        }
        JSONObject meta = new JSONObject().put("device", device()).put("created", System.currentTimeMillis())
                .put("app", "1.3").put("theme", themePref()).put("images", ids.size());
        if (backup) meta.put("backup", true);
        deleteTransferFiles();
        //noinspection ResultOfMethodCallIgnored
        transferDir.mkdirs();
        File out = new File(transferDir, "transfer.pnt");
        try {
            BufferedOutputStream os = new BufferedOutputStream(new FileOutputStream(out), 1 << 16);
            try {
                Transfer.write(os, pin, code, backup ? Transfer.ARGON_BACKUP : Transfer.ARGON_TRANSFER, random, meta.toString(), new String(plain, StandardCharsets.UTF_8), allLog().toString(), ids, this::readImage);
            } finally {
                os.close();
            }
            final int[] count = new int[2]; // [notes, images]
            InputStream in = new BufferedInputStream(new FileInputStream(out), 1 << 16);
            try {
                Transfer.read(in, pin, code, new Transfer.Sink() {
                    public void meta(String json) { }
                    public void data(String json) { count[0]++; }
                    public void log(String json) { }
                    public void image(String id, byte[] bytes) { count[1]++; }
                });
            } finally {
                in.close();
            }
            if (count[0] != 1 || count[1] != ids.size()) throw new IOException("the file didn't read back");
        } catch (Exception e) {
            deleteTransferFiles(); // no half-written file left behind (full storage, an unreadable picture)
            throw e;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
        transferFile = out;
        transferIsBackup = backup;
        log((backup ? "Backup created" : "Transfer file created") + (code == null ? "" : backup ? " (with a backup code)" : " (with a transfer code)"));
        return ok().put("bytes", out.length()).put("images", ids.size()).put("code", code == null ? "" : Transfer.formatCode(code));
    }

    /** Copies the installer and transfer file into a folder the person picked (USB stick, SD card, Download…). */
    void writeTransferTo(final Uri tree) {
        final ContentResolver cr = activity.getContentResolver();
        worker.execute(() -> {
            boolean ok = false;
            try {
                if (dataKey == null || transferFile == null) throw new IOException("nothing to save");
                Uri dir = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree));
                copyTo(cr, DocumentsContract.createDocument(cr, dir, "application/vnd.android.package-archive", apkName()), apkFile());
                Uri doc = DocumentsContract.createDocument(cr, dir, "application/octet-stream", transferName());
                copyTo(cr, doc, transferFile);
                if (!sameBytes(cr, doc, transferFile)) throw new IOException("the saved copy differs"); // a failing card or stick
                ok = true;
                log(transferIsBackup ? "Backup saved to a folder" : "Transfer files saved to a folder");
            } catch (Exception e) {
                ok = false;
            }
            activity.notify("__transferSaved", String.valueOf(ok));
        });
    }

    private static boolean sameBytes(ContentResolver cr, Uri doc, File f) throws Exception {
        InputStream a = cr.openInputStream(doc);
        if (a == null) return false;
        try (InputStream b = new FileInputStream(f)) {
            return MessageDigest.isEqual(sha256(a), sha256(b));
        } finally {
            a.close();
        }
    }

    private static byte[] sha256(InputStream in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        return md.digest();
    }

    private static void copyTo(ContentResolver cr, Uri target, File src) throws IOException {
        if (target == null) throw new IOException("couldn't create file");
        java.io.OutputStream out = cr.openOutputStream(target, "w");
        if (out == null) throw new IOException("no stream");
        InputStream in = new FileInputStream(src);
        try {
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } finally {
            in.close();
            out.close();
        }
    }

    /** A transfer file was picked on this (new) phone: check it and tell the page. */
    void transferPicked(final Uri uri) {
        final ContentResolver cr = activity.getContentResolver();
        worker.execute(() -> {
            String json;
            try {
                InputStream in = cr.openInputStream(uri);
                if (in == null) throw new IOException("can't open");
                try { restoreHeader = Transfer.readHeader(in); } finally { in.close(); }
                restoreUri = uri;
                json = ok().put("name", displayName(cr, uri)).put("pinLength", restoreHeader.pinLength).put("code", restoreHeader.needsCode()).toString();
            } catch (Exception e) {
                restoreUri = null;
                json = "{\"ok\":false,\"error\":\"not_transfer\",\"name\":" + JSONObject.quote(displayName(cr, uri)) + "}";
            }
            activity.notify("__transferPicked", JSONObject.quote(json));
        });
    }

    /** Collects what the transfer file contains while it's being decrypted. Images are stored as they arrive. */
    private static final class RestoreSink implements Transfer.Sink {
        final Vault vault;
        String meta, data, log;
        final List<String> stored = new ArrayList<>();
        RestoreSink(Vault vault) { this.vault = vault; }
        public void meta(String json) { meta = json; }
        public void data(String json) { data = json; }
        public void log(String json) { log = json; }
        public void image(String id, byte[] bytes) throws Exception {
            if (!validImageId(id)) return;
            vault.storeImage(id, bytes);
            stored.add(id);
        }
    }

    /** Restores a transfer file into a brand-new vault on this phone, protected by this phone's keystore. */
    /** arg: {"pin":"…","code":"…"} (or just the PIN, for a file without a code). */
    private JSONObject restoreTransfer(String arg) throws Exception {
        String pin = arg, code = null;
        if (arg.startsWith("{")) { JSONObject a = new JSONObject(arg); pin = a.optString("pin", null); code = a.optString("code", null); }
        if (file.exists()) return err("exists");
        if (restoreUri == null || restoreHeader == null) return err("no_file");
        if (pin == null || !pin.matches("\\d+") || pin.length() != restoreHeader.pinLength) return err("bad_pin");
        if (restoreHeader.needsCode() && (code = Transfer.normalizeCode(code)) == null) return err("bad_code");
        // A desktop backup asks for 512 MiB per guess: refuse cleanly rather than run out of memory (an Error the restore wouldn't catch).
        if (restoreHeader.memKiB * 1024L + (96L << 20) > Runtime.getRuntime().maxMemory()) return err("too_heavy");
        ContentResolver cr = activity.getContentResolver();
        InputStream in = cr.openInputStream(restoreUri);
        if (in == null) return err("no_file");
        JSONObject r = restoreFrom(in, pin, code);
        if (!r.optBoolean("ok")) return r;
        boolean deleted = false;
        if (!restoredBackup) try { deleted = DocumentsContract.deleteDocument(cr, restoreUri); } catch (Exception ignored) { } // a backup is kept: it's the person's copy
        restoreUri = null;
        restoreHeader = null;
        return r.put("deleted", deleted);
    }

    /** The restore itself, given the transfer file's bytes. Closes the stream. */
    JSONObject restoreFrom(InputStream in, String pin) throws Exception { return restoreFrom(in, pin, null); }

    JSONObject restoreFrom(InputStream in, String pin, String code) throws Exception {
        if (file.exists()) { in.close(); return err("exists"); }
        byte[] key = randomBytes(32);
        lockNow();
        dataKey = key;                  // images are encrypted with this key as they're restored
        RestoreSink sink = new RestoreSink(this);
        String failure = null;
        try {
            Transfer.read(new BufferedInputStream(in, 1 << 16), pin, code, sink);
            if (sink.data == null) failure = "damaged";
        } catch (Transfer.WrongPin e) {
            failure = "wrong_pin";
        } catch (Exception e) {
            failure = "damaged";
        } finally {
            in.close();
        }
        dataKey = null;                 // don't let lockNow() wipe the key we still need
        if (failure != null) {
            for (String id : sink.stored) //noinspection ResultOfMethodCallIgnored
                new File(imgDir, id + ".bin").delete();
            Arrays.fill(key, (byte) 0);
            return err(failure);
        }
        create(pin, sink.data.getBytes(StandardCharsets.UTF_8), key, null);
        Arrays.fill(key, (byte) 0);
        String from = "another phone";
        restoredBackup = false;
        try {
            JSONObject m = new JSONObject(sink.meta == null ? "{}" : sink.meta);
            from = m.optString("device", from);
            restoredBackup = m.optBoolean("backup");
            String theme = m.optString("theme", "");
            if (theme.equals("light") || theme.equals("dark") || theme.equals("system")) setTheme(theme);
        } catch (Exception ignored) { }
        try {
            JSONArray old = sink.log == null ? new JSONArray() : new JSONArray(sink.log);
            writeMainLog(old); // create() above left the vault unlocked
        } catch (Exception ignored) { }
        log((restoredBackup ? "Restored from a backup (made on " : "Restored from a transfer (from ") + from + ")");
        return ok().put("data", sink.data).put("from", from).put("images", sink.stored.size()).put("backup", restoredBackup);
    }

    private void erase() {
        lockNow();
        pendingImport = null;
        pendingExport = null;
        try { deleteKeystoreKey(KS_ALIAS); } catch (Exception ignored) { } // first: without it the vault can't be opened even from storage that survives deletion
        File[] imgs = imgDir.listFiles();
        if (imgs != null) for (File f : imgs) //noinspection ResultOfMethodCallIgnored
            f.delete();
        log("All notes erased");
        //noinspection ResultOfMethodCallIgnored
        file.delete();
        //noinspection ResultOfMethodCallIgnored
        tmp.delete();
        //noinspection ResultOfMethodCallIgnored
        mainLogFile.delete(); // the history (also unreadable now that the data key is gone); "All notes erased" stays in the pending log
        //noinspection ResultOfMethodCallIgnored
        duressFile.delete(); // no PIN left for it to stand beside
        resetFailures();
    }

    // ---------------------------------------------------------------- emergency erase (duress) PIN

    /**
     * duress.bin = "PND1" | salt(16) | HMAC-SHA256(Argon2id(duress PIN, salt), "LocalNote duress v1"), as on the desktop. Its own
     * salt, so it survives rewrapping. Cracking it offline gives only the duress PIN, never the real one.
     */
    private static byte[] duressTag(String pin, byte[] salt) throws Exception {
        byte[] k = derive(pin, salt, ARGON);
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(k, "HmacSHA256"));
            return m.doFinal("LocalNote duress v1".getBytes(StandardCharsets.US_ASCII));
        } finally { Arrays.fill(k, (byte) 0); }
    }

    private boolean isDuress(String pin) {
        try {
            if (!duressFile.exists()) return false;
            byte[] d = readAll(duressFile);
            if (d.length != 52 || !Arrays.equals(Arrays.copyOf(d, 4), DURESS_MAGIC)) return false;
            return MessageDigest.isEqual(duressTag(pin, Arrays.copyOfRange(d, 4, 20)), Arrays.copyOfRange(d, 20, 52));
        } catch (Exception e) { return false; }
    }

    /** The emergency erase PIN was entered: delete everything as if the app had never been set up, the log and settings included. */
    private void duressWipe() {
        erase();
        for (File f : new File[]{logFile, mainLogFile, duressFile}) //noinspection ResultOfMethodCallIgnored
            f.delete();
        try { deleteKeystoreKey(LOG_ALIAS); } catch (Exception ignored) { }
        prefs.edit().clear().commit();
    }

    /** Sets the emergency erase PIN: a full new PIN at least 3 digits away from the real one, so a typo can't erase the notes. */
    private JSONObject setDuress(String pin, String duress) throws Exception {
        if (dataKey == null) return err("locked");
        if (!validNewPin(duress) || pin == null) return err("bad_pin");
        if (weakPin(duress)) return err("weak_pin");
        JSONObject v = verify(pin);
        if (!v.optBoolean("ok")) return v;
        int diff = 0;
        for (int i = 0; i < duress.length(); i++) if (i >= pin.length() || pin.charAt(i) != duress.charAt(i)) diff++;
        if (pin.length() == duress.length() && diff < 3) return err("too_close");
        byte[] salt = randomBytes(16);
        byte[] content = concat(concat(DURESS_MAGIC, salt), duressTag(duress, salt));
        File t = new File(duressFile.getPath() + ".tmp");
        FileOutputStream fo = new FileOutputStream(t);
        try { fo.write(content); fo.getFD().sync(); } finally { fo.close(); }
        if (!t.renameTo(duressFile)) throw new IOException("rename failed");
        log("Emergency erase PIN turned on");
        return ok();
    }

    // ---------------------------------------------------------------- attempts

    private long waitSeconds() {
        long until = prefs.getLong("until", 0);
        long now = System.currentTimeMillis();
        if (until - now > MAX_LOCKOUT_MS) { // clock moved backwards
            until = now + MAX_LOCKOUT_MS;
            prefs.edit().putLong("until", until).commit();
        }
        return until > now ? (until - now + 999) / 1000 : 0;
    }

    private JSONObject failure() throws Exception {
        int fails = prefs.getInt("fails", 0) + 1;
        long wait = 0;
        if (fails >= FREE_ATTEMPTS) {
            int step = Math.min(fails - FREE_ATTEMPTS, 10);
            wait = Math.min(BASE_LOCKOUT_MS << step, MAX_LOCKOUT_MS);
        }
        prefs.edit().putInt("fails", fails).putLong("until", System.currentTimeMillis() + wait).commit();
        log(wait > 0 ? "Wrong PIN entered · locked for " + (wait / 1000) + "s" : "Wrong PIN entered");
        return err("wrong_pin").put("left", Math.max(0, FREE_ATTEMPTS - fails)).put("wait", wait / 1000);
    }

    private void resetFailures() {
        prefs.edit().putInt("fails", 0).putLong("until", 0).commit();
    }

    // ---------------------------------------------------------------- crypto

    private Wrapped wrap(String pin, byte[] salt, Kdf kdf, byte[] key) throws Exception {
        byte[] pinKey = derive(pin, salt, kdf);
        byte[] iv = randomBytes(12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(pinKey, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(MAGIC);
        byte[] ct = c.doFinal(key);
        Arrays.fill(pinKey, (byte) 0);
        byte[] inner = concat(iv, ct);
        Wrapped w = new Wrapped();
        // Never fall back to the PIN layer alone without saying so (it used to, silently): a keystore hiccup must not quietly
        // weaken the vault. The page reports "keystore" and nothing is written.
        w.blob = keystoreEncrypt(inner);
        w.mode = 1;
        return w;
    }

    private byte[] unwrap(String pin, byte[] salt, Kdf kdf, byte[] inner) throws Exception {
        byte[] pinKey = derive(pin, salt, kdf);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(pinKey, "AES"), new GCMParameterSpec(128, inner, 0, 12));
            c.updateAAD(MAGIC);
            return c.doFinal(inner, 12, inner.length - 12);
        } finally {
            Arrays.fill(pinKey, (byte) 0);
        }
    }

    static byte[] derive(String pin, byte[] salt, Kdf kdf) throws Exception {
        if (kdf.type == KDF_ARGON2ID) {
            byte[] pw = pin.getBytes(StandardCharsets.UTF_8);
            try {
                return Argon2.hash(pw, salt, kdf.iterations, kdf.memKiB, kdf.lanes, 32);
            } finally {
                Arrays.fill(pw, (byte) 0);
            }
        }
        PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, kdf.iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private void writeBody(byte[] plain) throws Exception {
        byte[] iv = randomBytes(12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(header);
        byte[] ct = c.doFinal(plain);
        FileOutputStream out = new FileOutputStream(tmp);
        try {
            out.write(header);
            out.write(iv);
            out.write(ct);
            out.getFD().sync();
        } finally {
            out.close();
        }
        if (!tmp.renameTo(file)) throw new IOException("rename failed");
    }

    private static byte[] decryptBody(byte[] key, Parsed p) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, p.iv));
        c.updateAAD(p.header);
        return c.doFinal(p.body);
    }

    // ---------------------------------------------------------------- keystore

    private static SecretKey keystoreKey(boolean create) throws Exception { return keystoreKey(KS_ALIAS, create); }

    private static SecretKey keystoreKey(String alias, boolean create) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        Key k = ks.getKey(alias, null);
        if (k == null && create) {
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            return kg.generateKey();
        }
        if (k == null) throw new IllegalStateException("no keystore key");
        return (SecretKey) k;
    }

    private static byte[] keystoreEncrypt(byte[] data) throws Exception { return keystoreEncrypt(KS_ALIAS, data); }

    private static byte[] keystoreEncrypt(String alias, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, keystoreKey(alias, true));
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(data);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        bo.write(iv.length);
        bo.write(iv);
        bo.write(ct);
        return bo.toByteArray();
    }

    private static byte[] keystoreDecrypt(byte[] blob) throws Exception { return keystoreDecrypt(KS_ALIAS, blob); }

    private static byte[] keystoreDecrypt(String alias, byte[] blob) throws Exception {
        int ivLen = blob[0] & 0xff;
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, keystoreKey(alias, false), new GCMParameterSpec(128, blob, 1, ivLen));
        return c.doFinal(blob, 1 + ivLen, blob.length - 1 - ivLen);
    }

    private static void deleteKeystoreKey() throws Exception { deleteKeystoreKey(KS_ALIAS); }

    private static void deleteKeystoreKey(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(alias)) ks.deleteEntry(alias);
    }

    // ---------------------------------------------------------------- images

    static boolean validImageId(String id) { return id != null && id.matches("[0-9a-f]{16}"); }

    /** Images live in files/images/<id>.bin, each encrypted with the same data key as the notes. */
    byte[] readImage(String id) throws Exception {
        if (dataKey == null) throw new IllegalStateException("locked");
        if (!validImageId(id)) throw new IOException("bad id");
        byte[] all = readAll(new File(imgDir, id + ".bin"));
        if (all.length < 32 || !Arrays.equals(Arrays.copyOf(all, 4), IMG_MAGIC)) throw new IOException("not an image file");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, all, 4, 12));
        c.updateAAD(concat(IMG_MAGIC, id.getBytes(StandardCharsets.US_ASCII)));
        return c.doFinal(all, 16, all.length - 16);
    }

    String storeImage(byte[] plain) throws Exception {
        StringBuilder id = new StringBuilder();
        for (byte b : randomBytes(8)) id.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return storeImage(id.toString(), plain);
    }

    String storeImage(String idText, byte[] plain) throws Exception {
        if (dataKey == null) throw new IllegalStateException("locked");
        if (!validImageId(idText)) throw new IOException("bad id");
        //noinspection ResultOfMethodCallIgnored
        imgDir.mkdirs();
        StringBuilder id = new StringBuilder(idText);
        byte[] iv = randomBytes(12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(concat(IMG_MAGIC, id.toString().getBytes(StandardCharsets.US_ASCII)));
        byte[] ct = c.doFinal(plain);
        File out = new File(imgDir, id + ".bin"), t = new File(imgDir, id + ".tmp");
        FileOutputStream fo = new FileOutputStream(t);
        try { fo.write(IMG_MAGIC); fo.write(iv); fo.write(ct); fo.getFD().sync(); } finally { fo.close(); }
        if (!t.renameTo(out)) throw new IOException("rename failed");
        return id.toString();
    }

    /** Reads picked photos, shrinks them to at most 1600px, encrypts and stores them. */
    void addImages(final List<Uri> uris) {
        final ContentResolver cr = activity.getContentResolver();
        worker.execute(() -> {
            StringBuilder sb = new StringBuilder("[");
            int failed = 0;
            for (Uri u : uris) {
                try {
                    if (dataKey == null) { failed++; continue; }
                    byte[] raw = readLimited(cr, u);
                    if (raw == null) { failed++; continue; }
                    Object[] im = processImage(raw, cr.getType(u));
                    byte[] bytes = (byte[]) im[0];
                    String id = storeImage(bytes);
                    String mime = (Boolean) im[3] ? "image/png" : "image/jpeg";
                    if (sb.length() > 1) sb.append(',');
                    sb.append("{\"id\":\"").append(id).append("\",\"pw\":").append(im[1]).append(",\"ph\":").append(im[2])
                      .append(",\"size\":").append(bytes.length + 32).append(",\"data\":")
                      .append(JSONObject.quote("data:" + mime + ";base64," + Base64.getEncoder().encodeToString(bytes))).append('}');
                } catch (Throwable t) {
                    failed++;
                }
            }
            activity.notifyImages(sb.append(']').toString(), failed);
        });
    }

    private static Object[] processImage(byte[] raw, String mime) throws IOException {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(raw, 0, raw.length, bounds);
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw new IOException("not an image");
        int sample = 1;
        while (Math.max(bounds.outWidth, bounds.outHeight) / (sample * 2) >= 1600) sample *= 2;
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inSampleSize = sample;
        Bitmap bm = BitmapFactory.decodeByteArray(raw, 0, raw.length, o);
        if (bm == null) throw new IOException("decode failed");
        int rotate = 0;
        try {
            ExifInterface exif = new ExifInterface(new ByteArrayInputStream(raw));
            int or = exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL);
            if (or == ExifInterface.ORIENTATION_ROTATE_90) rotate = 90;
            else if (or == ExifInterface.ORIENTATION_ROTATE_180) rotate = 180;
            else if (or == ExifInterface.ORIENTATION_ROTATE_270) rotate = 270;
        } catch (Exception ignored) { }
        float scale = Math.min(1f, 1600f / Math.max(bm.getWidth(), bm.getHeight()));
        Matrix m = new Matrix();
        if (scale < 1f) m.postScale(scale, scale);
        if (rotate != 0) m.postRotate(rotate);
        if (!m.isIdentity()) {
            Bitmap nb = Bitmap.createBitmap(bm, 0, 0, bm.getWidth(), bm.getHeight(), m, true);
            if (nb != bm) { bm.recycle(); bm = nb; }
        }
        boolean png = bm.hasAlpha() && mime != null && (mime.contains("png") || mime.contains("webp") || mime.contains("gif"));
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        bm.compress(png ? Bitmap.CompressFormat.PNG : Bitmap.CompressFormat.JPEG, 85, bo);
        Object[] r = {bo.toByteArray(), bm.getWidth(), bm.getHeight(), png};
        bm.recycle();
        return r;
    }

    // ---------------------------------------------------------------- export

    /** Writes the prepared export to the place the person chose. */
    void writeExport(final Uri uri) {
        final ContentResolver cr = activity.getContentResolver();
        worker.execute(() -> {
            Exporter.Output o = pendingExport;
            pendingExport = null;
            boolean ok = false;
            if (o != null) {
                try {
                    java.io.OutputStream out = cr.openOutputStream(uri, "wt");
                    if (out == null) throw new IOException("no stream");
                    try { out.write(o.bytes); } finally { out.close(); }
                    ok = true;
                    log("Exported " + o.count + (o.count == 1 ? " page" : " pages") + " as " + ("docx".equals(o.format) ? "Word" : "text"));
                } catch (Exception e) {
                    ok = false;
                }
            }
            activity.notifyExport(ok);
        });
    }

    void cancelExport() {
        worker.execute(() -> pendingExport = null);
    }

    // ---------------------------------------------------------------- access log

    private static String device() {
        try {
            String maker = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER;
            String model = Build.MODEL == null ? "" : Build.MODEL;
            if (!maker.isEmpty()) maker = maker.substring(0, 1).toUpperCase(Locale.ROOT) + maker.substring(1);
            String name = model.toLowerCase(Locale.ROOT).startsWith(maker.toLowerCase(Locale.ROOT)) ? model : (maker + " " + model).trim();
            return (name.isEmpty() ? "This phone" : name) + " · Android " + Build.VERSION.RELEASE;
        } catch (Throwable t) {
            return "This phone";
        }
    }

    /**
     * Appends to the activity log. The main log is encrypted with the data key, so reading it needs the PIN, and it's only
     * shown while unlocked. Events logged while locked (a wrong PIN) can't use that key, so they go to a small pending file
     * under a keystore key that needs no PIN, and are folded into the main log at the next unlock. (Before 1.5.0 the whole
     * log was that keystore file and outlived "Erase all notes"; an old log.bin reads as pending and moves over on unlock.)
     */
    private void log(String event) {
        try {
            JSONObject entry = new JSONObject().put("t", System.currentTimeMillis()).put("e", event).put("d", device());
            if (dataKey == null) { JSONArray p = readLog(); p.put(entry); writeLog(last(p)); return; }
            JSONArray arr = readMainLog(), pending = readLog();
            for (int k = 0; k < pending.length(); k++) arr.put(pending.get(k));
            arr.put(entry);
            writeMainLog(last(arr));
            //noinspection ResultOfMethodCallIgnored
            logFile.delete();
        } catch (Throwable ignored) { }
    }

    private static JSONArray last(JSONArray a) throws Exception {
        JSONArray r = new JSONArray();
        for (int k = Math.max(0, a.length() - MAX_LOG); k < a.length(); k++) r.put(a.get(k));
        return r;
    }

    /** The whole log, for display or transfer: the PIN-encrypted history plus anything still pending. Needs unlock. */
    private JSONArray allLog() throws Exception {
        JSONArray a = readMainLog(), p = readLog();
        for (int k = 0; k < p.length(); k++) a.put(p.get(k));
        return a;
    }

    /** logmain.bin = "PNL1" | iv(12) | AES-256-GCM(data key, "PNL1" as associated data), the same as on Windows. */
    private JSONArray readMainLog() {
        try {
            if (dataKey == null || !mainLogFile.exists()) return new JSONArray();
            byte[] all = readAll(mainLogFile);
            if (all.length < 33 || !Arrays.equals(Arrays.copyOf(all, 4), LOG_MAGIC)) return new JSONArray();
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(128, all, 4, 12));
            c.updateAAD(LOG_MAGIC);
            return new JSONArray(new String(c.doFinal(all, 16, all.length - 16), StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return new JSONArray(); // a log left under an older data key: start a new one
        }
    }

    private void writeMainLog(JSONArray arr) throws Exception {
        if (dataKey == null) throw new IllegalStateException("locked");
        writeLogWith(dataKey, mainLogFile, arr);
    }

    private void writeLogWith(byte[] key, File target, JSONArray arr) throws Exception {
        byte[] iv = randomBytes(12), plain = arr.toString().getBytes(StandardCharsets.UTF_8);
        writeAtomic(target, concat(concat(LOG_MAGIC, iv), gcm(Cipher.ENCRYPT_MODE, key, iv, LOG_MAGIC, plain, 0, plain.length)));
    }

    private JSONArray readLog() {
        try {
            if (!logFile.exists()) return new JSONArray();
            byte[] all = readAll(logFile);
            if (all.length < 5 || !Arrays.equals(Arrays.copyOf(all, 4), LOG_MAGIC)) return new JSONArray();
            byte[] body = Arrays.copyOfRange(all, 5, all.length);
            byte[] plain = all[4] == 1 ? keystoreDecrypt(LOG_ALIAS, body) : body;
            return new JSONArray(new String(plain, StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return new JSONArray();
        }
    }

    private void writeLog(JSONArray arr) throws Exception {
        byte[] plain = arr.toString().getBytes(StandardCharsets.UTF_8);
        byte[] body;
        int mode;
        try { body = keystoreEncrypt(LOG_ALIAS, plain); mode = 1; } catch (Throwable t) { body = plain; mode = 0; }
        File t = new File(logFile.getPath() + ".tmp");
        FileOutputStream fo = new FileOutputStream(t);
        try { fo.write(LOG_MAGIC); fo.write(mode); fo.write(body); fo.getFD().sync(); } finally { fo.close(); }
        if (!t.renameTo(logFile)) throw new IOException("rename failed");
    }

    // ---------------------------------------------------------------- file format

    /**
     * v2 header: "PNV1" | 2 | keystoreMode | kdfType | pinLength | iterations(4) | memoryKiB(4) | lanes(1) | salt(16) | wrapLen(2) | wrapped
     * (v1 header, still readable: "PNV1" | 1 | keystoreMode | iterations(4) | salt(16) | wrapLen(2) | wrapped — PBKDF2, 6 digits)
     */
    private static byte[] buildHeader(byte[] salt, Kdf kdf, Wrapped w) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(bo);
        o.write(MAGIC);
        o.writeByte(2);
        o.writeByte(w.mode);
        o.writeByte(kdf.type);
        o.writeByte(kdf.pinLength);
        o.writeInt(kdf.iterations);
        o.writeInt(kdf.memKiB);
        o.writeByte(kdf.lanes);
        o.write(salt);
        o.writeShort(w.blob.length);
        o.write(w.blob);
        o.flush();
        return bo.toByteArray();
    }

    private static Parsed parse(byte[] all) throws IOException {
        ByteBuffer b = ByteBuffer.wrap(all);
        byte[] m = new byte[4];
        b.get(m);
        if (!Arrays.equals(m, MAGIC)) throw new IOException("not a vault");
        int version = b.get();
        Parsed p = new Parsed();
        p.mode = b.get();
        if (version == 1) {
            int iterations = b.getInt();
            if (iterations < 1000 || iterations > 10_000_000) throw new IOException("bad header");
            p.kdf = new Kdf(KDF_PBKDF2, iterations, 0, 1, 6);
        } else if (version == 2) {
            int type = b.get(), pinLength = b.get(), iterations = b.getInt(), memKiB = b.getInt(), lanes = b.get();
            if (type == KDF_ARGON2ID) {
                if (iterations < 1 || iterations > 20 || memKiB < 8192 || memKiB > 1 << 20 || lanes < 1 || lanes > 16) throw new IOException("bad header");
            } else if (type == KDF_PBKDF2) {
                if (iterations < 1000 || iterations > 10_000_000) throw new IOException("bad header");
            } else throw new IOException("unknown kdf");
            if (pinLength < 4 || pinLength > 16) throw new IOException("bad header");
            p.kdf = new Kdf(type, iterations, memKiB, lanes, pinLength);
        } else throw new IOException("unsupported version");
        p.salt = new byte[16];
        b.get(p.salt);
        int len = b.getShort() & 0xffff;
        p.wrapped = new byte[len];
        b.get(p.wrapped);
        p.header = Arrays.copyOfRange(all, 0, b.position());
        p.iv = new byte[12];
        b.get(p.iv);
        p.body = new byte[b.remaining()];
        b.get(p.body);
        return p;
    }

    private static byte[] readAll(File f) throws IOException {
        InputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream((int) Math.max(64, f.length()));
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
            return bo.toByteArray();
        } finally {
            in.close();
        }
    }

    // ---------------------------------------------------------------- helpers

    private byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    /** Any PIN an existing vault might use (6 digits for pre-1.3 vaults, 10 now). */
    private static boolean validPin(String pin) {
        return pin != null && pin.matches("\\d{4,16}");
    }

    /**
     * Easy-to-guess new PINs: 3 or fewer different digits, a block of up to 5 digits repeated (1212121212, 1234512345), or the
     * same step all along (0123456789, 9876543210). Same rule as the desktop apps. Only new PINs are checked.
     */
    static boolean weakPin(String pin) {
        if (pin.chars().distinct().count() <= 3) return true;
        for (int p = 1; p <= 5; p++) { boolean rep = true; for (int i = p; i < pin.length() && rep; i++) rep = pin.charAt(i) == pin.charAt(i - p); if (rep) return true; }
        int step = (pin.charAt(1) - pin.charAt(0) + 10) % 10;
        for (int i = 2; i < pin.length(); i++) if ((pin.charAt(i) - pin.charAt(i - 1) + 10) % 10 != step) return false;
        return true;
    }

    /** New PINs must be exactly 10 digits. */
    static boolean validNewPin(String pin) {
        return pin != null && pin.matches("\\d{" + PIN_LENGTH + "}");
    }

    private static JSONObject ok() throws Exception {
        return new JSONObject().put("ok", true);
    }

    private static JSONObject err(String code) throws Exception {
        return new JSONObject().put("ok", false).put("error", code);
    }
}

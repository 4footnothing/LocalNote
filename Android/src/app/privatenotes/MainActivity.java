package app.privatenotes;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.os.PersistableBundle;
import android.content.Intent;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.print.PrintAttributes;
import android.print.PrintManager;
import android.provider.MediaStore;
import android.view.View;
import android.view.Window;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

public final class MainActivity extends Activity {
    static final int BG_LIGHT = 0xFFFFFFFF;
    static final int BG_DARK = 0xFF191919;
    private static final String ASSET_ROOT = "file:///android_asset/";

    private SecureWebView web;
    private Vault vault;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private static final int REQ_PICK = 41;
    private static final int REQ_IMAGE = 42;
    private static final int REQ_SAVE = 43;
    private static final int REQ_TREE = 44;
    private static final int REQ_TRANSFER = 45;
    private static final long PICKER_GRACE_MS = 60_000L; // was 3 minutes: long enough for a picker or USB settings, not to leave it open
    private static final long CLIPBOARD_CLEAR_MS = 60_000L;

    private final Runnable safetyLock = () -> { if (vault != null) vault.lockAsync(); };
    // While the system file picker is open the app stays unlocked, but only for a few minutes.
    private final Runnable pickerTimeout = () -> {
        if (web != null) web.evaluateJavascript("window.__appHidden&&window.__appHidden()", null);
        ui.postDelayed(safetyLock, 4000);
    };
    // True while one of our own system screens (file picker, photo picker, save dialog, print) is on top.
    private boolean picking = false;
    private boolean paused = false;
    // While the transfer screen is open, the person may visit USB settings; allow a few minutes away.
    private volatile boolean transferMode = false;
    private WebView printView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Blocks screenshots, screen recording and the preview in the recent-apps screen.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);

        vault = new Vault(this);
        web = new SecureWebView(this);
        WebView.setWebContentsDebuggingEnabled(false);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccess(false);          // assets still load; the rest of the file system does not
        s.setAllowContentAccess(false);
        s.setDomStorageEnabled(false);        // nothing is kept in browser storage
        s.setGeolocationEnabled(false);
        s.setSupportZoom(false);
        s.setBuiltInZoomControls(false);
        s.setDisplayZoomControls(false);
        s.setBlockNetworkLoads(true);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        s.setMediaPlaybackRequiresUserGesture(true);

        // Accessibility services, autofill and the assistant can read whatever a view exposes, and FLAG_SECURE doesn't stop
        // them: the notes view exposes nothing (as on the desktop, where the page is hidden from UI Automation; screen readers
        // are deliberately unsupported). Taps are ignored while another app draws over this one (tapjacking of the PIN pad).
        web.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
        web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        if (Build.VERSION.SDK_INT >= 30) web.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
        if (Build.VERSION.SDK_INT >= 34) web.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);
        web.setFilterTouchesWhenObscured(true);
        ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).addPrimaryClipChangedListener(clipWatch);

        web.setWebViewClient(new LockedDownClient());
        web.addJavascriptInterface(vault, "VaultBridge");

        boolean dark = isDark(vault.themePref());
        web.setBackgroundColor(dark ? BG_DARK : BG_LIGHT);
        setContentView(web);
        applySystemBars(dark);
        web.loadUrl(ASSET_ROOT + "index.html");
        handleShare(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShare(intent);
    }

    /** Text or files shared to the app (for example from Samsung Notes → Share). */
    @SuppressWarnings("deprecation")
    private void handleShare(Intent it) {
        if (it == null) return;
        String action = it.getAction();
        if (!Intent.ACTION_SEND.equals(action) && !Intent.ACTION_SEND_MULTIPLE.equals(action)) return;
        List<Uri> uris = new ArrayList<>();
        try {
            if (Intent.ACTION_SEND.equals(action)) {
                Uri u = it.getParcelableExtra(Intent.EXTRA_STREAM);
                if (u != null) uris.add(u);
            } else {
                ArrayList<Uri> list = it.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                if (list != null) for (Uri u : list) if (u != null) uris.add(u);
            }
        } catch (Exception ignored) { }
        if (uris.isEmpty()) addClipUris(it.getClipData(), uris);
        CharSequence text = it.getCharSequenceExtra(Intent.EXTRA_TEXT);
        String subject = it.getStringExtra(Intent.EXTRA_SUBJECT);
        it.setAction(Intent.ACTION_MAIN); // don't import twice if the activity is recreated
        vault.importItems(uris, text == null ? null : text.toString(), subject);
    }

    private static void addClipUris(ClipData clip, List<Uri> out) {
        if (clip == null) return;
        for (int k = 0; k < clip.getItemCount(); k++) {
            Uri u = clip.getItemAt(k).getUri();
            if (u != null) out.add(u);
        }
    }

    /** Opens the system file picker for Word / Text / zip files. Called from the page. */
    void pickFiles() {
        runOnUiThread(() -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            i.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                    "text/*",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "application/msword",
                    "application/zip",
                    "application/x-zip-compressed",
                    "application/octet-stream"});
            i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            launch(i, REQ_PICK);
        });
    }

    /** Photo picker for adding images to a page. */
    void pickImages() {
        runOnUiThread(() -> {
            Intent i;
            if (Build.VERSION.SDK_INT >= 33) {
                i = new Intent(MediaStore.ACTION_PICK_IMAGES);
                i.putExtra(MediaStore.EXTRA_PICK_IMAGES_MAX, 10);
            } else {
                i = new Intent(Intent.ACTION_GET_CONTENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("image/*");
                i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            }
            launch(i, REQ_IMAGE);
        });
    }

    /** "Save to phone" dialog for an export the vault has prepared. */
    void saveFile(final String name, final String mime) {
        runOnUiThread(() -> {
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType(mime);
            i.putExtra(Intent.EXTRA_TITLE, name);
            if (!launch(i, REQ_SAVE)) { vault.cancelExport(); notifyExport(false); }
        });
    }

    /** Renders an HTML page in a hidden, locked-down WebView and opens Android's print screen (Save as PDF). */
    void printHtml(final String title, final String html) {
        runOnUiThread(() -> {
            WebView pv = new WebView(this);
            WebSettings ps = pv.getSettings();
            ps.setJavaScriptEnabled(false);
            ps.setAllowFileAccess(false);
            ps.setAllowContentAccess(false);
            ps.setBlockNetworkLoads(true);
            pv.setWebViewClient(new PrintClient(this, title));
            printView = pv;
            pv.loadDataWithBaseURL(null, html, "text/html", "utf-8", null);
        });
    }

    void startPrint(WebView view, String title) {
        PrintManager pm = (PrintManager) getSystemService(PRINT_SERVICE);
        if (pm == null) return;
        markAway();
        pm.print(title, view.createPrintDocumentAdapter(title),
                new PrintAttributes.Builder().setMediaSize(PrintAttributes.MediaSize.ISO_A4).build());
    }

    private boolean launch(Intent i, int code) {
        markAway();
        try {
            startActivityForResult(i, code);
            return true;
        } catch (ActivityNotFoundException e) {
            picking = false;
            return false;
        }
    }

    /** Lets a system screen open without locking. If nothing actually opens, the exemption lapses. */
    private void markAway() {
        picking = true;
        ui.postDelayed(() -> { if (!paused) picking = false; }, 3000);
    }

    /** Used by the USB code before Android shows its "allow access to this device?" dialog. */
    void allowSystemScreen() { ui.post(this::markAway); }

    void setTransferMode(boolean on) { transferMode = on; }

    /** Copies files to a phone on the USB cable. Called on the vault's worker thread. */
    String usbSend(File[] files, String[] names) { return UsbTransfer.send(this, files, names); }

    /** Lets the person pick a folder (USB stick, SD card, Download…) for the transfer files. */
    void pickFolder() {
        runOnUiThread(() -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
            if (!launch(i, REQ_TREE)) notify("__transferSaved", "false");
        });
    }

    /** On a new phone: pick the transfer file to restore. */
    void pickTransferFile() {
        runOnUiThread(() -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            launch(i, REQ_TRANSFER);
        });
    }

    /** Calls window[fn](arg) in the page. arg must already be a JavaScript literal. */
    void notify(final String fn, final String jsArg) {
        ui.post(() -> {
            if (web != null) web.evaluateJavascript("window." + fn + "&&window." + fn + "(" + jsArg + ")", null);
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        ui.removeCallbacks(pickerTimeout);
        List<Uri> uris = new ArrayList<>();
        if (resultCode == RESULT_OK && data != null) {
            addClipUris(data.getClipData(), uris);
            if (uris.isEmpty() && data.getData() != null) uris.add(data.getData());
        }
        if (requestCode == REQ_PICK) {
            if (!uris.isEmpty()) vault.importItems(uris, null, null);
        } else if (requestCode == REQ_IMAGE) {
            if (!uris.isEmpty()) vault.addImages(uris);
        } else if (requestCode == REQ_SAVE) {
            if (!uris.isEmpty()) vault.writeExport(uris.get(0));
            else { vault.cancelExport(); notifyExport(false); }
        } else if (requestCode == REQ_TREE) {
            if (!uris.isEmpty()) vault.writeTransferTo(uris.get(0));
            else notify("__transferSaved", "false");
        } else if (requestCode == REQ_TRANSFER) {
            if (!uris.isEmpty()) vault.transferPicked(uris.get(0));
        }
    }

    void notifyImages(final String json, final int failed) {
        ui.post(() -> {
            if (web != null) web.evaluateJavascript("window.__imagesAdded&&window.__imagesAdded(" + JSONObject.quote(json) + "," + failed + ")", null);
        });
    }

    void notifyExport(final boolean ok) {
        ui.post(() -> {
            if (web != null) web.evaluateJavascript("window.__exportDone&&window.__exportDone(" + ok + ")", null);
        });
    }

    void notifyImport() {
        ui.post(() -> {
            if (web != null) web.evaluateJavascript("window.__importPending&&window.__importPending()", null);
        });
    }

    boolean sysDark() {
        int mode = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return mode == Configuration.UI_MODE_NIGHT_YES;
    }

    private boolean isDark(String pref) {
        return "dark".equals(pref) || (!"light".equals(pref) && sysDark());
    }

    void applyTheme(final String pref) {
        runOnUiThread(() -> {
            boolean dark = isDark(pref);
            int c = dark ? BG_DARK : BG_LIGHT;
            if (web != null) web.setBackgroundColor(c);
            getWindow().getDecorView().setBackgroundColor(c);
            applySystemBars(dark);
        });
    }

    @SuppressWarnings("deprecation")
    private void applySystemBars(boolean dark) {
        Window w = getWindow();
        int c = dark ? BG_DARK : BG_LIGHT;
        w.setStatusBarColor(c);
        w.setNavigationBarColor(c);
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController ic = w.getInsetsController();
            if (ic != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                ic.setSystemBarsAppearance(dark ? 0 : mask, mask);
            }
        } else {
            View d = w.getDecorView();
            int flags = d.getSystemUiVisibility();
            int mask = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= 27) mask |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            d.setSystemUiVisibility(dark ? (flags & ~mask) : (flags | mask));
        }
    }

    /** Sends the result of a vault call back to the page. */
    void deliver(final String id, final String result) {
        ui.post(() -> {
            if (web == null) return;
            web.evaluateJavascript("window.__resolve&&window.__resolve(" + JSONObject.quote(id) + ","
                    + JSONObject.quote(result) + ")", null);
        });
    }

    @Override
    protected void onStart() {
        super.onStart();
        ui.removeCallbacks(safetyLock);
        ui.removeCallbacks(pickerTimeout);
    }

    @Override
    protected void onResume() {
        super.onResume();
        paused = false;
        picking = false;
    }

    @Override
    protected void onPause() {
        super.onPause();
        paused = true;
    }

    // ---------------------------------------------------------------- clipboard

    private String copied;      // text we put on the clipboard and haven't cleared yet
    private int ownChanges = 0; // clipboard changes we made ourselves and haven't seen reported yet
    private final Runnable clipTimeout = this::clearCopied;
    private final ClipboardManager.OnPrimaryClipChangedListener clipWatch = () -> { if (ownChanges > 0) ownChanges--; else copied = null; }; // someone else copied since

    /**
     * Copied note text goes on the clipboard marked sensitive (ClipDescription.EXTRA_IS_SENSITIVE: Gboard, Samsung Keyboard
     * and Android 13+ keep it out of clipboard history and hide it in the preview), and is cleared after a minute or when the
     * app is left, unless something else has been copied since. Called from the page through the bridge.
     */
    void copyText(String text) {
        runOnUiThread(() -> {
            if (text == null || text.isEmpty()) return;
            ClipData clip = ClipData.newPlainText("", text);
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(Build.VERSION.SDK_INT >= 33 ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
            ownChanges++;
            ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(clip);
            copied = text;
            ui.removeCallbacks(clipTimeout);
            ui.postDelayed(clipTimeout, CLIPBOARD_CLEAR_MS);
        });
    }

    private void clearCopied() {
        ui.removeCallbacks(clipTimeout);
        if (copied == null) return;
        copied = null;
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        ownChanges++;
        try {
            if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip(); else cm.setPrimaryClip(ClipData.newPlainText("", ""));
        } catch (Exception e) { ownChanges--; }
    }

    @Override
    protected void onStop() {
        super.onStop();
        clearCopied(); // also while our own picker is up: nothing copied should wait on the clipboard while the app isn't in front
        if (picking || transferMode) { // our own picker / USB settings: don't lock yet, but don't wait forever either
            ui.removeCallbacks(pickerTimeout);
            ui.postDelayed(pickerTimeout, PICKER_GRACE_MS);
            return;
        }
        // Ask the page to save and lock; as a fallback, drop the key a few seconds later regardless.
        if (web != null) web.evaluateJavascript("window.__appHidden&&window.__appHidden()", null);
        ui.removeCallbacks(safetyLock);
        ui.postDelayed(safetyLock, 4000);
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (web != null) web.evaluateJavascript("window.__sysTheme&&window.__sysTheme(" + sysDark() + ")", null);
        applyTheme(vault.themePref());
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (web == null) { super.onBackPressed(); return; }
        web.evaluateJavascript("window.__back?window.__back():false", handled -> {
            if (!"true".equals(handled)) moveTaskToBack(true);
        });
    }

    @Override
    protected void onDestroy() {
        ui.removeCallbacks(safetyLock);
        ui.removeCallbacks(pickerTimeout);
        clearCopied();
        ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).removePrimaryClipChangedListener(clipWatch);
        if (vault != null) vault.lockAsync();
        if (web != null) {
            web.removeJavascriptInterface("VaultBridge");
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }

    /** Only the app's own bundled page may load; every other request and navigation is refused. */
    static final class LockedDownClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return true;
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            String url = request.getUrl().toString();
            if (url.startsWith(ASSET_ROOT)) return null;
            return new WebResourceResponse("text/plain", "utf-8", 403, "Blocked",
                    new HashMap<String, String>(), new ByteArrayInputStream(new byte[0]));
        }
    }

    /** Waits for the export page to finish rendering, then hands it to the print screen. */
    static final class PrintClient extends WebViewClient {
        private final MainActivity activity;
        private final String title;
        private boolean started;

        PrintClient(MainActivity activity, String title) { this.activity = activity; this.title = title; }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) { return true; }

        @Override
        public void onPageFinished(WebView view, String url) {
            if (started) return;
            started = true;
            activity.startPrint(view, title);
        }
    }
}

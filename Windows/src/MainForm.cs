using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace LocalNote
{
    /// <summary>The app window: hosts the same page as the Android app in WebView2, locked down, hidden from screen capture.</summary>
    sealed class MainForm : Form, IHost
    {
        const string Host = "https://privatenotes.local/", AppUrl = Host + "index.html", PrintHost = "https://print.privatenotes.local/", PrintUrl = PrintHost + "doc.html";
        static readonly Color BgLight = Color.White, BgDark = Color.FromArgb(0x19, 0x19, 0x19);
        const int WM_COPYDATA = 0x004A;

        [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(IntPtr h, uint a);
        [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int value, int size);
        [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO i);
        [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
        [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public int cbSize; public uint dwTime; }
        [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
        [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
        [DllImport("user32.dll")] static extern bool SystemParametersInfo(int action, int param, out int value, int ini);
        const int BACKGROUND_LOCK_MS = 60 * 1000, CLIPBOARD_CLEAR_MS = 60 * 1000;
        static readonly int MyPid = System.Diagnostics.Process.GetCurrentProcess().Id;
        [StructLayout(LayoutKind.Sequential)] struct COPYDATASTRUCT { public IntPtr dwData; public int cbData; public IntPtr lpData; }

        readonly WebView2 web = new WebView2 { Dock = DockStyle.Fill };
        readonly Vault vault;
        readonly SecureInput shield;
        readonly System.Windows.Forms.Timer reinstall = new System.Windows.Forms.Timer { Interval = 1000 };
        readonly System.Windows.Forms.Timer safetyLock = new System.Windows.Forms.Timer { Interval = 4000 };
        readonly System.Windows.Forms.Timer idleCheck = new System.Windows.Forms.Timer { Interval = 10000 };
        readonly System.Windows.Forms.Timer clipboardClear = new System.Windows.Forms.Timer { Interval = CLIPBOARD_CLEAR_MS };
        uint copiedSeq; // clipboard sequence number right after the app put text there; 0 = nothing of ours on it
        DateTime? backgroundSince; // when another program's window came to the front while unlocked
        AppGuard.Launch launch;
        readonly string[] approve; // {op, src, dest} when Explorer asked to move/delete the app
        readonly List<string> startupImports;
        byte[] page;
        string printHtml, crashDir;
        bool closingForReal, transferMode, quietStart;
        public int ExitCode = 1;

        public MainForm(AppGuard.Launch launch, string[] approve, List<string> imports)
        {
            this.launch = launch; this.approve = approve; startupImports = imports;
            Text = "LocalNote";
            Size = new Size(1000, 760); MinimumSize = new Size(420, 560);
            StartPosition = FormStartPosition.CenterScreen;
            if (approve != null) { Size = new Size(460, 720); TopMost = true; }
            vault = new Vault(this, AppGuard.DataDir, AppGuard.CacheDir);
            shield = new SecureInput(() => IsHandleCreated ? Handle : IntPtr.Zero, s => { if (Watchdog.Intruder == null) Notify("__secureKey", s); }); // keep PIN digits out of reach of an intruder
            Controls.Add(web);
            ApplyBackground();
            reinstall.Tick += (s, e) => { if (ContainsFocus) shield.Install(); };
            safetyLock.Tick += (s, e) => { safetyLock.Stop(); vault.LockAsync(); };
            idleCheck.Tick += (s, e) =>
            {
                if (!vault.Unlocked) { backgroundSince = null; return; }
                // In front = the foreground window is ours (the app's own dialogs count, other programs don't).
                int pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid);
                if (pid == MyPid) backgroundSince = null; else if (backgroundSince == null) backgroundSince = DateTime.UtcNow;
                bool background = backgroundSince != null && (DateTime.UtcNow - backgroundSince.Value).TotalMilliseconds >= BACKGROUND_LOCK_MS;
                // Idle = no physical input (shield.PhysicalIdleMs): a program injecting input can't keep the app open.
                int saver; bool screenSaver = SystemParametersInfo(0x0072 /* SPI_GETSCREENSAVERRUNNING */, 0, out saver, 0) && saver != 0;
                if (background || screenSaver || (shield.PhysicalIdleMs ?? IdleMs()) >= vault.IdleMinutes * 60000L) { backgroundSince = null; AppHidden(); }
            };
            idleCheck.Start();
            clipboardClear.Tick += (s, e) => ClearCopied();
            SystemEvents.SessionSwitch += OnSessionSwitch;
            SystemEvents.PowerModeChanged += OnPower;
            SystemEvents.UserPreferenceChanged += OnPrefs;
        }

        // ---------------------------------------------------------------- capture protection

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            // Excluded from every capture API (screenshots, screen sharing, recording, remote viewers): they see nothing where this window is.
            uint a;
            bool ok = SetWindowDisplayAffinity(Handle, 0x11 /* WDA_EXCLUDEFROMCAPTURE, Windows 10 2004+ */) && GetWindowDisplayAffinity(Handle, out a) && a == 0x11;
            if (!ok) ok = SetWindowDisplayAffinity(Handle, 0x01 /* WDA_MONITOR: shows as black instead */) && GetWindowDisplayAffinity(Handle, out a) && a == 0x01;
            if (!ok)
            {
                MessageBox.Show("Windows wouldn't hide LocalNote from screen capture, so it won't open. Update Windows and try again.", "LocalNote", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Environment.Exit(3);
            }
            ApplyTitleBar();
            shield.WatchTouch(Handle);
        }

        protected override async void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            try
            {
                page = AppGuard.Resource("LocalNote.index.html");
                var opts = new CoreWebView2EnvironmentOptions
                {
                    ExclusiveUserDataFolderAccess = true, // or any program running as you can join this browser process and read the open page (F43)
                    IsCustomCrashReportingEnabled = true, // a renderer dump can hold note text: never send it to Microsoft (the default follows Windows' diagnostic setting)
                    // No background traffic: no SmartScreen lookups, component updates, crash uploads or "suggestions".
                    AdditionalBrowserArguments = "--disable-features=msSmartScreenProtection,AutofillServerCommunication,msEdgeTranslate,msReadAloud,SpareRendererForSitePerProcess " +
                        "--disable-background-networking --disable-component-update --disable-breakpad --no-pings --disable-sync --disable-domain-reliability --disable-gpu-shader-disk-cache"
                };
                string webDir = approve == null ? AppGuard.WebDir : Path.Combine(AppGuard.WebDir, "approve"); // Explorer's PIN check can run beside the open app
                await AppGuard.BrowserGone(webDir);
                var env = await CoreWebView2Environment.CreateAsync(null, webDir, opts);
                crashDir = env.FailureReportFolderPath;
                DeleteCrashData(); // and don't keep earlier dumps on disk
                env.ProcessInfosChanged += (o, a) => ShieldWebView(); // a new renderer (the PDF view, a crash restart) gets shielded as it appears
                var co = env.CreateCoreWebView2ControllerOptions();
                co.IsInPrivateModeEnabled = true; // nothing (cache, storage, history) is written to disk
                await web.EnsureCoreWebView2Async(env, co);
                ShieldWebView(); // before the page loads, so before the PIN or any note reaches these processes
                var w = web.CoreWebView2;
                var s = w.Settings;
                s.AreDevToolsEnabled = false; s.AreBrowserAcceleratorKeysEnabled = false; s.IsStatusBarEnabled = false;
                s.IsZoomControlEnabled = false; s.IsPinchZoomEnabled = false; s.IsSwipeNavigationEnabled = false;
                s.IsPasswordAutosaveEnabled = false; s.IsGeneralAutofillEnabled = false; s.AreHostObjectsAllowed = false;
                s.IsBuiltInErrorPageEnabled = false; s.IsReputationCheckingRequired = false; s.IsScriptEnabled = true; s.IsWebMessageEnabled = true;
                web.AllowExternalDrop = false;
                web.DefaultBackgroundColor = BackColor;
                w.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
                w.WebResourceRequested += (o, a) => { if (a.Request.Uri.StartsWith(MediaUrl)) ServeMedia(env, a); else a.Response = Serve(env, a.Request.Uri, false); };
                w.NavigationStarting += (o, a) => { if (a.Uri != AppUrl) a.Cancel = true; };
                w.FrameNavigationStarting += (o, a) => a.Cancel = true;
                w.NewWindowRequested += (o, a) => a.Handled = true;
                w.DownloadStarting += (o, a) => a.Cancel = true;
                w.PermissionRequested += (o, a) => a.State = CoreWebView2PermissionState.Deny;
                w.LaunchingExternalUriScheme += (o, a) => a.Cancel = true;
                w.ContextMenuRequested += (o, a) =>
                {
                    var keep = new HashSet<string> { "cut", "copy", "paste", "pasteAndMatchStyle", "selectAll", "undo", "redo", "emoji", "spellCheck" };
                    for (int i = a.MenuItems.Count - 1; i >= 0; i--)
                        if (a.MenuItems[i].Kind != CoreWebView2ContextMenuItemKind.Separator && !keep.Contains(a.MenuItems[i].Name)) a.MenuItems.RemoveAt(i);
                };
                w.WebMessageReceived += OnMessage;
                await w.AddScriptToExecuteOnDocumentCreatedAsync(Shim());
                w.Navigate(AppUrl);
                if (startupImports != null && startupImports.Count > 0) vault.ImportItems(startupImports, null, null);
            }
            catch (Exception ex)
            {
                MessageBox.Show("LocalNote couldn't start its window (Microsoft Edge WebView2).\n\n" + ex.Message + "\n\nIf this keeps happening after restarting the PC, another program may be holding LocalNote's browser folder. If you don't know why, scan the PC.", "LocalNote", MessageBoxButtons.OK, MessageBoxIcon.Error);
                closingForReal = true; Close();
            }
        }

        void DeleteCrashData()
        {
            if (crashDir == null) return;
            try { foreach (var f in Directory.GetFiles(crashDir, "*", SearchOption.AllDirectories)) { try { File.Delete(f); } catch { } } } catch { } // one in use is skipped: the next start gets it
        }

        static long IdleMs()
        {
            var i = new LASTINPUTINFO { cbSize = Marshal.SizeOf(typeof(LASTINPUTINFO)) };
            return GetLastInputInfo(ref i) ? (uint)Environment.TickCount - i.dwTime : 0; // uint maths survives the 49-day tick wrap
        }

        /// <summary>
        /// Text copied in the app goes on the clipboard marked to stay out of clipboard history (Win+V), the cloud clipboard
        /// and clipboard monitors that honour the flag, and is cleared after a minute or when the app locks, if still there.
        /// </summary>
        void CopyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            var d = new DataObject();
            d.SetData(DataFormats.UnicodeText, text);
            d.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
            d.SetData("CanIncludeInClipboardHistory", new MemoryStream(BitConverter.GetBytes(0)));
            d.SetData("CanUploadToCloudClipboard", new MemoryStream(BitConverter.GetBytes(0)));
            try { Clipboard.SetDataObject(d, true, 5, 100); } catch (ExternalException) { return; } // another app holds the clipboard open
            copiedSeq = GetClipboardSequenceNumber();
            clipboardClear.Stop(); clipboardClear.Start();
        }

        void ClearCopied()
        {
            clipboardClear.Stop();
            if (copiedSeq != 0 && GetClipboardSequenceNumber() == copiedSeq) { try { Clipboard.Clear(); } catch (ExternalException) { } } // never wipe what the user copied elsewhere since
            copiedSeq = 0;
        }

        CoreWebView2WebResourceResponse Serve(CoreWebView2Environment env, string uri, bool print)
        {
            if (uri == AppUrl && page != null) return env.CreateWebResourceResponse(new MemoryStream(page), 200, "OK", "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store");
            if (uri == PrintUrl && printHtml != null) return env.CreateWebResourceResponse(new MemoryStream(Encoding.UTF8.GetBytes(printHtml)), 200, "OK", "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store");
            return env.CreateWebResourceResponse(new MemoryStream(new byte[0]), 403, "Blocked", "Content-Type: text/plain");
        }

        const string MediaUrl = Host + "media/";

        /// <summary>Feeds a video or sound to the player from memory (never through a file or the cache), with byte ranges so seeking works.</summary>
        async void ServeMedia(CoreWebView2Environment env, CoreWebView2WebResourceRequestedEventArgs a)
        {
            var d = a.GetDeferral();
            try
            {
                byte[] m = await vault.ReadMediaAsync(a.Request.Uri.Substring(MediaUrl.Length)); // back on the UI thread after this
                if (m == null) { a.Response = env.CreateWebResourceResponse(new MemoryStream(new byte[0]), 404, "Not found", "Content-Type: text/plain"); return; }
                long from = 0, to = m.Length - 1;
                var h = a.Request.Headers;
                var r = System.Text.RegularExpressions.Regex.Match(h.Contains("Range") ? h.GetHeader("Range") : "", @"^bytes=(\d+)-(\d*)$");
                if (r.Success)
                {
                    from = long.Parse(r.Groups[1].Value);
                    if (r.Groups[2].Value != "") to = Math.Min(to, long.Parse(r.Groups[2].Value));
                    if (from > to) { a.Response = env.CreateWebResourceResponse(new MemoryStream(new byte[0]), 416, "Range Not Satisfiable", "Content-Range: bytes */" + m.Length); return; }
                }
                string headers = "Content-Type: " + Media.Mime(m) + "\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nContent-Length: " + (to - from + 1)
                    + (r.Success ? "\r\nContent-Range: bytes " + from + "-" + to + "/" + m.Length : "");
                a.Response = env.CreateWebResourceResponse(new MemoryStream(m, (int)from, (int)(to - from + 1), false), r.Success ? 206 : 200, r.Success ? "Partial Content" : "OK", headers);
            }
            catch { a.Response = env.CreateWebResourceResponse(new MemoryStream(new byte[0]), 403, "Blocked", "Content-Type: text/plain"); }
            finally { d.Complete(); }
        }

        /// <summary>The page talks to window.VaultBridge exactly as on Android; this recreates it over WebView2 messages.</summary>
        string Shim()
        {
            var win = new Dictionary<string, object> { { "mode", approve != null ? "approve" : launch == AppGuard.Launch.Copy ? "copy" : launch == AppGuard.Launch.Moved ? "moved" : "normal" } };
            if (approve != null) { win["op"] = approve[0]; win["src"] = approve[1]; win["dest"] = approve[2]; }
            if (launch == AppGuard.Launch.Copy) win["original"] = AppGuard.RegisteredExe();
            win["path"] = AppGuard.ExePath;
            var st = new Dictionary<string, object> { { "theme", vault.ThemePref() }, { "sysDark", SysDark() }, { "win", win } };
            // Keep the page out of UI Automation (F17) with aria-hidden, re-applied on every DOM change and focus change.
            // Chromium ignores aria-hidden on an ancestor of the focused element (the whole editor screen leaked while
            // typing), so the focus path stays un-hidden and everything beside it is hidden, at every level, including the
            // focused element's own children (the editor's text blocks). Attributes are re-set each time: deep content
            // rendered under an already-hidden element stays exposed until the attribute is set again. Only the focused
            // element's own direct text can still show (a focused title box's value). The test build (-E2E) skips all this
            // so UI tests can read the page.
#if E2E
            const string hide = "";
#else
            const string hide = @"const hideAll = () => {
    const path = new Set(); for (let n = document.activeElement; n; n = n.parentElement) path.add(n);
    const walk = p => { for (const el of p.children) if (path.has(el)) { el.removeAttribute('aria-hidden'); walk(el); } else el.setAttribute('aria-hidden', 'true'); };
    walk(document.body);
  };
  document.addEventListener('DOMContentLoaded', () => { hideAll(); new MutationObserver(hideAll).observe(document.body, { childList: true, subtree: true, characterData: true }); });
  document.addEventListener('focusin', hideAll); document.addEventListener('focusout', hideAll);
  ";
#endif
            return @"(() => {
  " + hide + @"const st = " + Json.Write(st) + @";
  const wv = window.chrome.webview, post = m => wv.postMessage(m);
  window.__win = st.win;
  window.VaultBridge = {
    call: (id, method, arg) => post({ t: 'call', id: id, method: method, arg: arg }),
    getTheme: () => st.theme,
    setTheme: t => { st.theme = t; post({ t: 'setTheme', v: t }); },
    isSystemDark: () => st.sysDark,
    pickFiles: () => post({ t: 'pickFiles' }),
    pickImages: () => post({ t: 'pickImages' }),
    pickMedia: () => post({ t: 'pickMedia' }),
    pickTransfer: () => post({ t: 'pickTransfer' }),
    setTransferMode: on => post({ t: 'transferMode', v: !!on }),
    win: (t, v) => post({ t: t, v: v })
  };
  wv.addEventListener('message', e => {
    const m = e.data;
    if (m.fn === '__bridgeState') { Object.assign(st, m.args[0]); return; }
    const f = window[m.fn];
    if (typeof f === 'function') f.apply(window, m.args || []);
  });
})();";
        }

        void OnMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            if (e.Source != AppUrl) return;
            Dictionary<string, object> m;
            try { m = Json.Obj(e.WebMessageAsJson); } catch { return; }
            string t = Json.Str(m, "t");
            switch (t)
            {
                case "call":
                    {
                        string method = Json.Str(m, "method");
                        if ((method == "export" || method == "printPdf") && !PhysicalRecently()) { Notify("__resolve", Json.Str(m, "id"), "{\"ok\":false,\"error\":\"internal\"}"); return; }
                        if ((method == "unlock" || method == "setup" || method == "verify" || method == "changePin" || method == "prepareTransfer" || method == "setDuress" || method == "approveFileOp" || method == "moveApp" || method == "deleteApp") && Watchdog.Intruder != null) { Notify("__resolve", Json.Str(m, "id"), "{\"ok\":false,\"error\":\"intruder\"}"); return; }
                    }
                    if (launch == AppGuard.Launch.Copy) { Notify("__resolve", Json.Str(m, "id"), "{\"ok\":false,\"error\":\"copy\"}"); return; }
                    vault.Call(Json.Str(m, "id"), Json.Str(m, "method"), Json.Str(m, "arg", ""));
                    break;
                case "setTheme": vault.SetTheme(Json.Str(m, "v")); break;
                case "transferMode": transferMode = Json.Bool(m, "v"); break;
                case "copy": if (PhysicalRecently()) CopyText(Json.Str(m, "v")); break;
                case "pickFiles":
                    {
                        var p = Pick("Choose Word or Text files", "Notes (*.docx;*.txt;*.md;*.zip)|*.docx;*.txt;*.md;*.zip|All files (*.*)|*.*", true);
                        if (p != null) vault.ImportItems(p, null, null);
                        break;
                    }
                case "pickImages":
                    {
                        var p = Pick("Choose pictures", "Pictures (*.jpg;*.jpeg;*.png;*.gif;*.bmp;*.tif;*.tiff)|*.jpg;*.jpeg;*.png;*.gif;*.bmp;*.tif;*.tiff|All files (*.*)|*.*", true);
                        if (p != null) vault.AddImages(p.Take(10).ToList());
                        break;
                    }
                case "pickMedia":
                    {
                        var p = Pick("Choose videos or sounds", Media.FILTER + "|All files (*.*)|*.*", true);
                        if (p != null) vault.AddMedia(p.Take(5).ToList());
                        break;
                    }
                case "pickTransfer":
                    {
                        var p = Pick("Choose the Private Notes transfer file", "Private Notes transfer (*.pnt)|*.pnt|All files (*.*)|*.*", false);
                        if (p != null) vault.TransferPicked(p[0]);
                        break;
                    }
                case "approveCancel": ExitCode = 1; closingForReal = true; Close(); break;
                case "close": closingForReal = true; Close(); break;
            }
        }

        /// <summary>
        /// Copying and exporting take note text out of the app, so they need a real person: physical key or mouse input in the
        /// app within the last 10 s. A program sending keystrokes or clicks (SendInput, or messages posted to the window) could
        /// otherwise press Ctrl+A, Ctrl+C and read the clipboard, or click through Export, without reading any memory.
        /// </summary>
        bool PhysicalRecently() { long? idle = shield.PhysicalIdleMs; return idle == null || idle < 10000; }

        List<string> Pick(string title, string filter, bool multi)
        {
            return FileDialogs.Open(this, title, filter, multi); // never recorded in Recent Items or the dialog history
        }

        // ---------------------------------------------------------------- IHost

        public void Notify(string fn, params object[] args)
        {
            if (IsDisposed) return;
            string json = Json.Write(new Dictionary<string, object> { { "fn", fn }, { "args", args } });
            try { BeginInvoke((Action)(() => { if (web.CoreWebView2 != null) web.CoreWebView2.PostWebMessageAsJson(json); })); } catch (InvalidOperationException) { }
        }

        void Ui(Action a) { try { BeginInvoke(a); } catch (InvalidOperationException) { } }

        public void SaveFile(string name, string mime)
        {
            Ui(() =>
            {
                string ext = Path.GetExtension(name);
                // the file is named after the note: FileDialogs keeps it out of Recent Items and the dialog history
                string path = FileDialogs.Save(this, "Export", (ext.Length > 0 ? ext.TrimStart('.').ToUpperInvariant() + " file (*" + ext + ")|*" + ext + "|" : "") + "All files (*.*)|*.*", name);
                if (path != null) vault.WriteExport(path);
                else { vault.CancelExport(); Notify("__exportDone", false); }
            });
        }

        public void PrintHtml(string title, string html)
        {
            Ui(async () =>
            {
                string path = FileDialogs.Save(this, "Export as PDF", "PDF (*.pdf)|*.pdf", title + ".pdf");
                if (path == null) return;
                // A hidden, script-free WebView renders the export page, then prints it straight to PDF.
                var holder = new Form { ShowInTaskbar = false, Opacity = 0, Size = new Size(10, 10), StartPosition = FormStartPosition.Manual, Location = new Point(-32000, -32000) };
                holder.HandleCreated += (s, e) => SetWindowDisplayAffinity(holder.Handle, 0x11);
                var pv = new WebView2 { Dock = DockStyle.Fill };
                holder.Controls.Add(pv);
                holder.Show(this);
                bool ok = false;
                try
                {
                    var co = web.CoreWebView2.Environment.CreateCoreWebView2ControllerOptions();
                    co.IsInPrivateModeEnabled = true;
                    await pv.EnsureCoreWebView2Async(web.CoreWebView2.Environment, co);
                    var w = pv.CoreWebView2;
                    w.Settings.IsScriptEnabled = false; w.Settings.AreDevToolsEnabled = false;
                    printHtml = html;
                    w.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
                    w.WebResourceRequested += (o, a) => a.Response = Serve(w.Environment, a.Request.Uri, true);
                    w.NavigationStarting += (o, a) => { if (a.Uri != PrintUrl) a.Cancel = true; };
                    var done = new TaskCompletionSourceLite();
                    w.NavigationCompleted += (o, a) => done.Set();
                    w.Navigate(PrintUrl);
                    await done.Task;
                    var ps = w.Environment.CreatePrintSettings();
                    ps.PageWidth = 8.27; ps.PageHeight = 11.69; ps.ShouldPrintBackgrounds = true;
                    ok = await w.PrintToPdfAsync(path, ps);
                }
                catch { ok = false; }
                finally { printHtml = null; holder.Close(); holder.Dispose(); }
                if (!ok) MessageBox.Show(this, "The PDF couldn't be saved.", "LocalNote", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            });
        }

        sealed class TaskCompletionSourceLite
        {
            readonly System.Threading.Tasks.TaskCompletionSource<bool> t = new System.Threading.Tasks.TaskCompletionSource<bool>();
            public System.Threading.Tasks.Task Task { get { return t.Task; } }
            public void Set() { t.TrySetResult(true); }
        }

        public void PickTransferFolder()
        {
            Ui(() =>
            {
                using (var d = new FolderBrowserDialog { Description = "Choose a folder for the transfer files (for example a USB stick)", ShowNewFolderButton = true })
                {
                    if (d.ShowDialog(this) == DialogResult.OK) vault.WriteTransferTo(d.SelectedPath);
                    else Notify("__transferSaved", false);
                }
            });
        }

        public void SetTransferMode(bool on) { transferMode = on; }

        public void ThemeChanged(string pref)
        {
            Ui(() => { ApplyBackground(); ApplyTitleBar(); });
            Notify("__bridgeState", new Dictionary<string, object> { { "theme", pref } });
        }

        public void MoveApp()
        {
            Ui(() =>
            {
                if (AppGuard.MoveInteractive(this)) { closingForReal = true; Close(); }
                else Notify("__moveCancelled");
            });
        }

        public void DeleteApp()
        {
            Ui(() =>
            {
                vault.Post(() => { AppGuard.Uninstall(vault, true); Ui(() => { closingForReal = true; Close(); }); });
            });
        }

        public void FileOpApproved()
        {
            // Explorer is waiting on us. Quit the main window (it holds files open), then lift the protection.
            Program.QuitMainInstance();
            AppGuard.ApproveExplorerOp(approve[0], approve[1], approve[2], vault);
            ExitCode = 0;
            Ui(() => { closingForReal = true; Close(); });
        }

        /// <summary>
        /// The notes live mostly in WebView2's processes (browser, renderer, GPU), not in this one: give each the same
        /// permissions as this process (see AppGuard.ShieldProcess). Ones already shielded are skipped.
        /// </summary>
        void ShieldWebView()
        {
            // the whole tree, not GetProcessInfos(): that leaves out the crash handler (verified), which holds full-access handles to the rest
            try { foreach (int pid in AppGuard.Descendants("msedgewebview2.exe")) AppGuard.ShieldProcess(pid); } catch { }
        }

        public void Unlocked()
        {
            Ui(ShieldWebView); // belt and braces: catch any process that appeared without an event
            if (launch != AppGuard.Launch.Moved) return;
            AppGuard.AcceptNewLocation();
            launch = AppGuard.Launch.Normal;
        }

        // ---------------------------------------------------------------- locking

        /// <summary>
        /// Locked after an unlock. The PIN and note text may still be in this process's and WebView2's memory (strings
        /// can't be wiped; measured: the PIN was still there 15 s after locking). Start a fresh copy, which opens locked
        /// in the same place, and exit: Windows frees this process's memory, so nothing is left for a memory scraper.
        /// </summary>
        public void Relocked() { Ui(Relaunch); }

        /// <summary>Set by Program when the previous window locked because of an intruder: shown once this one is up.</summary>
        public string Alert;

        void OnIntruder(string name)
        {
            if (vault.Unlocked) { Alert = name; vault.LockAsync(); return; } // Relaunch frees the memory first, the new window tells you
            Warn(name);
        }

        void Warn(string name)
        {
            MessageBox.Show(this, name + " has access to LocalNote's memory: it opened LocalNote's processes with rights to read or change them. Only administrators can do that once LocalNote is running, or a program that started LocalNote itself.\n\nLocalNote locked and pauses PIN entry while that access lasts. If PIN entry stays paused, close LocalNote and open it again. If you don't know this program, it may be malware: don't enter your PIN, and scan the PC.", "LocalNote - another program is watching", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            if (Alert != null) { string a = Alert; Alert = null; BeginInvoke((Action)(() => Warn(a))); }
            // Started once the window exists, so its warning can show. Also for the Explorer add-in's PIN check, which since 0.9.0
            // runs in a fresh copy that nobody holds a handle to (Program.ApproveInFreshCopy).
            Watchdog.Found += n => Ui(() => OnIntruder(n)); Watchdog.Start();
        }

        void Relaunch()
        {
            if (closingForReal || approve != null || IsDisposed) return;
            if (!IsWindowEnabled(Handle)) { var t = new System.Windows.Forms.Timer { Interval = 2000 }; t.Tick += (s, e) => { t.Dispose(); Relaunch(); }; t.Start(); return; } // one of our dialogs is open
            int pid; GetWindowThreadProcessId(GetForegroundWindow(), out pid);
            var b = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
            string state = WindowState == FormWindowState.Minimized ? "min" : WindowState == FormWindowState.Maximized ? "max" : "normal";
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(AppGuard.ExePath, "--relaunch " + MyPid + " " + state + " " + b.X + "," + b.Y + "," + b.Width + "," + b.Height + " " + (pid == MyPid ? "1" : "0") + (Alert != null ? " --intruder \"" + Alert + "\"" : "")) { UseShellExecute = false }); }
            catch { return; } // stay open (locked) rather than vanish
            closingForReal = true; Close();
        }

        /// <summary>Puts a relaunched window where the previous one was, without taking the focus if that one didn't have it.</summary>
        public void Restore(string state, string bounds, bool front)
        {
            int[] p; try { p = bounds.Split(',').Select(int.Parse).ToArray(); } catch { p = new int[0]; }
            var r = p.Length == 4 ? new Rectangle(p[0], p[1], p[2], p[3]) : Rectangle.Empty;
            if (Screen.AllScreens.Any(s => s.WorkingArea.IntersectsWith(r))) { StartPosition = FormStartPosition.Manual; Bounds = r; }
            WindowState = state == "min" ? FormWindowState.Minimized : state == "max" ? FormWindowState.Maximized : FormWindowState.Normal;
            quietStart = !front;
        }

        protected override bool ShowWithoutActivation { get { return quietStart; } }

        void AppHidden()
        {
            if (approve != null) return;
            ClearCopied();
            Notify("__appHidden");
            safetyLock.Stop(); safetyLock.Start(); // drop the key a few seconds later regardless
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (WindowState == FormWindowState.Minimized) AppHidden();
            else safetyLock.Stop();
        }

        void OnSessionSwitch(object s, SessionSwitchEventArgs e)
        {
            if (e.Reason == SessionSwitchReason.SessionLock || e.Reason == SessionSwitchReason.ConsoleDisconnect || e.Reason == SessionSwitchReason.RemoteDisconnect) Ui(AppHidden);
        }

        void OnPower(object s, PowerModeChangedEventArgs e) { if (e.Mode == PowerModes.Suspend) Ui(AppHidden); }

        void OnPrefs(object s, UserPreferenceChangedEventArgs e)
        {
            if (e.Category != UserPreferenceCategory.General) return;
            Ui(() => { ApplyBackground(); ApplyTitleBar(); });
            Notify("__bridgeState", new Dictionary<string, object> { { "sysDark", SysDark() } });
            Notify("__sysTheme", SysDark());
        }

        protected override void OnActivated(EventArgs e) { base.OnActivated(e); shield.Install(); reinstall.Start(); }
        protected override void OnDeactivate(EventArgs e) { base.OnDeactivate(e); reinstall.Stop(); }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!closingForReal && approve == null && web.CoreWebView2 != null)
            {
                // Let the page save and lock first, as on Android when the app is left.
                e.Cancel = true;
                closingForReal = true;
                Notify("__appHidden");
                var t = new System.Windows.Forms.Timer { Interval = 700 };
                t.Tick += (s, a) => { t.Stop(); Close(); };
                t.Start();
                return;
            }
            base.OnFormClosing(e);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            SystemEvents.PowerModeChanged -= OnPower;
            SystemEvents.UserPreferenceChanged -= OnPrefs;
            idleCheck.Stop();
            ClearCopied();
            shield.Dispose();
            var drained = new ManualResetEvent(false);
            vault.Post(() => drained.Set());
            vault.LockAsync();
            drained.WaitOne(5000); // let pending saves finish
            DeleteCrashData(); // a renderer crash while unlocked leaves a dump with note text: don't leave it until the next start
            base.OnFormClosed(e);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x00FF /* WM_INPUT */) shield.RawInput();
            if (m.Msg == WM_COPYDATA && approve == null)
            {
                // A second launch (e.g. files dropped on the exe) hands its files to this window.
                try
                {
                    var cds = (COPYDATASTRUCT)Marshal.PtrToStructure(m.LParam, typeof(COPYDATASTRUCT));
                    string text = Marshal.PtrToStringUni(cds.lpData, cds.cbData / 2);
                    var files = text.Split('\n').Where(f => f.Length > 0 && File.Exists(f)).ToList();
                    if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                    Activate();
                    if (files.Count > 0 && launch != AppGuard.Launch.Copy) vault.ImportItems(files, null, null);
                }
                catch { }
                m.Result = (IntPtr)1;
                return;
            }
            base.WndProc(ref m);
        }

        // ---------------------------------------------------------------- theme

        static bool SysDark()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                    return k != null && Convert.ToInt32(k.GetValue("AppsUseLightTheme", 1)) == 0;
            }
            catch { return false; }
        }

        bool IsDark() { string p = vault.ThemePref(); return p == "dark" || (p != "light" && SysDark()); }

        void ApplyBackground()
        {
            BackColor = IsDark() ? BgDark : BgLight;
            if (web.CoreWebView2 != null) web.DefaultBackgroundColor = BackColor;
        }

        void ApplyTitleBar()
        {
            if (!IsHandleCreated) return;
            int on = IsDark() ? 1 : 0;
            DwmSetWindowAttribute(Handle, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, ref on, 4);
        }
    }
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using static LocalNote.N;

namespace LocalNote
{
    /// <summary>
    /// The app window: a GTK 3 window hosting the same page as Windows and Android in WebKitGTK, locked down: ephemeral
    /// (nothing written to disk), no navigation away, no developer tools, no context menu, served from a private scheme.
    /// All GTK work happens on the main thread; other threads hand work over with Ui().
    /// </summary>
    sealed unsafe class MainWindow : IHost
    {
        const string AppUrl = "localnote://app/index.html", MediaUrl = "localnote://app/media/", PrintUrl = "localnote://print/doc.html";
        const int BACKGROUND_LOCK_MS = 60 * 1000, CLIPBOARD_CLEAR_MS = 60 * 1000, SAFETY_LOCK_MS = 4000;

        static MainWindow W; // the callbacks below are static C entry points; there's one window per process
        static readonly ConcurrentQueue<Action> uiQueue = new ConcurrentQueue<Action>();

        readonly Vault vault;
        readonly byte[] page;
        readonly List<string> startupImports;
        IntPtr win, view, ctx, printWin, printView;
        string printHtml, printPath, copied;
        bool closingForReal, hiddenSent;
        int modal; // our own dialogs open: the window isn't "active" then, but that's not the app being left
        long lastInputMs = Environment.TickCount64;
        long? backgroundSince;
        uint safetyTimer, clipTimer;
        IntPtr colorSettings;

        public MainWindow(List<string> imports)
        {
            W = this;
            startupImports = imports;
            vault = new Vault(this, AppGuard.DataDir, AppGuard.CacheDir);
            using (var s = typeof(MainWindow).Assembly.GetManifestResourceStream("LocalNote.index.html")) { var m = new MemoryStream(); s.CopyTo(m); page = m.ToArray(); }

            win = gtk_window_new(0);
            gtk_window_set_title(win, "LocalNote");
            gtk_window_set_icon_name(win, "accessories-text-editor");
            gtk_window_set_default_size(win, 1000, 760);
            gtk_widget_set_size_request(win, 420, 560);

            ctx = webkit_web_context_new_ephemeral(); // like WebView2 InPrivate: no cache, storage or history on disk
            webkit_web_context_set_cache_model(ctx, 0 /* document viewer: no memory cache either */);
            webkit_web_context_register_uri_scheme(ctx, "localnote", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, void>)&OnScheme, IntPtr.Zero, IntPtr.Zero);
            webkit_security_manager_register_uri_scheme_as_secure(webkit_web_context_get_security_manager(ctx), "localnote");

            view = webkit_web_view_new_with_context(ctx);
            LockDown(webkit_web_view_get_settings(view), true);
            IntPtr ucm = webkit_web_view_get_user_content_manager(view);
            Connect(ucm, "script-message-received::bridge", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, void>)&OnMessage);
            webkit_user_content_manager_register_script_message_handler(ucm, "bridge");
            IntPtr script = webkit_user_script_new(Shim(), 1 /* top frame only */, 0 /* at document start */, IntPtr.Zero, IntPtr.Zero);
            webkit_user_content_manager_add_script(ucm, script);
            webkit_user_script_unref(script);
            Connect(view, "decide-policy", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, int, IntPtr, int>)&OnDecide);
            Connect(view, "context-menu", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, int>)&OnContextMenu);
            foreach (var w in new[] { win, view }) Connect(w, "event", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, int>)&OnEvent);
            Connect(win, "delete-event", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, int>)&OnDelete);
            Connect(win, "destroy", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, void>)&OnDestroy);
            gtk_container_add(win, view);
            ApplyBackground();
            WatchSystem();
            g_timeout_add(1000, (IntPtr)(delegate* unmanaged<IntPtr, int>)&OnTick, IntPtr.Zero);
        }

        static void LockDown(IntPtr s, bool scripts)
        {
            Setting(s, "enable_javascript", scripts);
            Setting(s, "enable_developer_extras", false);
            Setting(s, "enable_write_console_messages_to_stdout", false);
            Setting(s, "javascript_can_access_clipboard", false);
            Setting(s, "javascript_can_open_windows_automatically", false);
            Setting(s, "enable_html5_local_storage", false);
            Setting(s, "enable_html5_database", false);
            Setting(s, "enable_page_cache", false);
            Setting(s, "enable_media_stream", false);
            Setting(s, "enable_webrtc", false);
            Setting(s, "enable_hyperlink_auditing", false);
            Setting(s, "enable_back_forward_navigation_gestures", false);
            Setting(s, "enable_java", false);
            Setting(s, "enable_plugins", false);
        }

        public void Show(string[] restore)
        {
            if (restore != null) Restore(restore[0], restore[1], restore[2] == "1");
            gtk_widget_show_all(win);
            if (restore != null && restore[0] == "max") gtk_window_maximize(win);
            if (restore != null && restore[0] == "min") gtk_window_iconify(win);
            webkit_web_view_load_uri(view, AppUrl);
            if (startupImports != null && startupImports.Count > 0) vault.ImportItems(startupImports, null, null);
        }

        /// <summary>Files handed over by a second launch (Program's socket).</summary>
        public void Forwarded(List<string> files)
        {
            Ui(() =>
            {
                gtk_window_present(win);
                if (files.Count > 0) vault.ImportItems(files, null, null);
            });
        }

        // ---------------------------------------------------------------- thread hand-over

        public static void Ui(Action a) { uiQueue.Enqueue(a); g_idle_add((IntPtr)(delegate* unmanaged<IntPtr, int>)&DrainUi, IntPtr.Zero); }

        [UnmanagedCallersOnly]
        static int DrainUi(IntPtr _)
        {
            Action a;
            while (uiQueue.TryDequeue(out a)) Safe(a);
            return 0; // run once
        }

        /// <summary>An exception escaping into GTK would end the process: log it instead.</summary>
        static void Safe(Action a) { try { a(); } catch (Exception e) { Console.Error.WriteLine("LocalNote: " + e.GetType().Name + ": " + e.Message); } }

        // ---------------------------------------------------------------- page and bridge

        /// <summary>The page talks to window.VaultBridge exactly as on Android and Windows; this recreates it over WebKit messages.</summary>
        string Shim()
        {
            var win = new Dictionary<string, object> { { "mode", "normal" }, { "platform", "linux" }, { "path", AppGuard.ExePath } };
            var st = new Dictionary<string, object> { { "theme", vault.ThemePref() }, { "sysDark", SysDark() }, { "win", win } };
            // Keeps the page out of the accessibility tree (AT-SPI, readable by any program on the desktop), as on Windows (F17):
            // the focus path stays un-hidden (WebKit, like Chromium, won't hide the focused element's ancestors) and everything beside it is hidden.
            const string hide = @"const hideAll = () => {
    const path = new Set(); for (let n = document.activeElement; n; n = n.parentElement) path.add(n);
    const walk = p => { for (const el of p.children) if (path.has(el)) { el.removeAttribute('aria-hidden'); walk(el); } else el.setAttribute('aria-hidden', 'true'); };
    walk(document.body);
  };
  document.addEventListener('DOMContentLoaded', () => { hideAll(); new MutationObserver(hideAll).observe(document.body, { childList: true, subtree: true, characterData: true }); });
  document.addEventListener('focusin', hideAll); document.addEventListener('focusout', hideAll);
  ";
            return @"(() => {
  " + hide + @"const st = " + Json.Write(st) + @";
  const h = window.webkit.messageHandlers.bridge, post = m => h.postMessage(JSON.stringify(m));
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
  window.__lnRecv = m => {
    if (m.fn === '__bridgeState') { Object.assign(st, m.args[0]); return; }
    const f = window[m.fn];
    if (typeof f === 'function') f.apply(window, m.args || []);
  };
})();";
        }

        public void Notify(string fn, params object[] args)
        {
            string js = "window.__lnRecv(" + Json.Write(new Dictionary<string, object> { { "fn", fn }, { "args", args } }) + ")"; // Json escapes < and U+2028: safe as script source
            Ui(() => { if (view != IntPtr.Zero && !closedView) webkit_web_view_run_javascript(view, js, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); });
        }
        bool closedView;

        [UnmanagedCallersOnly]
        static void OnMessage(IntPtr ucm, IntPtr result, IntPtr data)
        {
            Safe(() =>
            {
                if (Str(webkit_web_view_get_uri(W.view)) != AppUrl) return;
                string json = TakeStr(jsc_value_to_string(webkit_javascript_result_get_js_value(result)));
                Dictionary<string, object> m;
                try { m = Json.Obj(json); } catch { return; }
                W.Handle(m);
            });
        }

        void Handle(Dictionary<string, object> m)
        {
            switch (Json.Str(m, "t"))
            {
                case "call": vault.Call(Json.Str(m, "id"), Json.Str(m, "method"), Json.Str(m, "arg", "")); break;
                case "setTheme": vault.SetTheme(Json.Str(m, "v")); break;
                case "transferMode": break;
                case "copy": CopyText(Json.Str(m, "v")); break;
                // Dialogs run their own main loop: start them from an idle callback, not from inside WebKit's signal.
                case "pickFiles": Ui(() => { var p = Pick("Choose Word or Text files", "Notes", new[] { "*.docx", "*.txt", "*.md", "*.zip" }, true); if (p != null) vault.ImportItems(p, null, null); }); break;
                case "pickImages": Ui(() => { var p = Pick("Choose pictures", "Pictures", new[] { "*.jpg", "*.jpeg", "*.png", "*.gif", "*.bmp", "*.tif", "*.tiff", "*.webp", "*.heic" }, true); if (p != null) vault.AddImages(p.Take(10).ToList()); }); break;
                case "pickMedia": Ui(() => { var p = Pick("Choose videos or sounds", "Videos and sounds", new[] { "*.mp4", "*.m4v", "*.mov", "*.m4a", "*.mp3", "*.wav" }, true); if (p != null) vault.AddMedia(p.Take(5).ToList()); }); break;
                case "pickTransfer": Ui(() => { var p = Pick("Choose the Private Notes transfer file", "Private Notes transfer", new[] { "*.pnt" }, false); if (p != null) vault.TransferPicked(p[0]); }); break;
                case "close": Close(); break;
            }
        }

        [UnmanagedCallersOnly]
        static void OnScheme(IntPtr req, IntPtr data)
        {
            try
            {
                string uri = Str(webkit_uri_scheme_request_get_uri(req));
                if (uri == AppUrl) { Respond(req, W.page, "text/html"); return; }
                if (uri == PrintUrl && W.printHtml != null) { Respond(req, Encoding.UTF8.GetBytes(W.printHtml), "text/html"); return; }
                if (uri != null && uri.StartsWith(MediaUrl))
                {
                    // shortcut: the whole clip in one response, no byte ranges, so seeking in long videos may not work; add them with webkit_uri_scheme_response (WebKitGTK 2.36+) if needed
                    g_object_ref(req);
                    W.vault.ReadMediaAsync(uri.Substring(MediaUrl.Length)).ContinueWith(t => Ui(() =>
                    {
                        try { if (t.Result != null) Respond(req, t.Result, Media.Mime(t.Result)); else Fail(req); }
                        finally { g_object_unref(req); }
                    }));
                    return;
                }
                Fail(req);
            }
            catch { Fail(req); }
        }

        static void Respond(IntPtr req, byte[] data, string mime)
        {
            IntPtr bytes;
            fixed (byte* p = data) bytes = g_bytes_new(p, (nuint)data.Length);
            IntPtr stream = g_memory_input_stream_new_from_bytes(bytes);
            g_bytes_unref(bytes);
            webkit_uri_scheme_request_finish(req, stream, data.Length, mime);
            g_object_unref(stream);
        }

        static void Fail(IntPtr req)
        {
            IntPtr e = g_error_new_literal(g_quark_from_string("localnote"), 1, "blocked");
            webkit_uri_scheme_request_finish_error(req, e);
            g_error_free(e);
        }

        /// <summary>Only the app page itself (and the print page in its own view) may load; links, new windows and downloads are refused.</summary>
        [UnmanagedCallersOnly]
        static int OnDecide(IntPtr view, IntPtr decision, int type, IntPtr data)
        {
            try
            {
                if (type == POLICY_NAVIGATION || type == POLICY_NEW_WINDOW)
                {
                    string uri = Str(webkit_uri_request_get_uri(webkit_navigation_action_get_request(webkit_navigation_policy_decision_get_navigation_action(decision))));
                    bool allowed = type == POLICY_NAVIGATION && (view == W.view ? uri == AppUrl : uri == PrintUrl);
                    if (allowed) return 0; // default: use
                    webkit_policy_decision_ignore(decision);
                    return 1;
                }
                if (type == POLICY_RESPONSE && webkit_response_policy_decision_is_mime_type_supported(decision) == 0) { webkit_policy_decision_ignore(decision); return 1; } // would be a download
            }
            catch { webkit_policy_decision_ignore(decision); return 1; }
            return 0;
        }

        // shortcut: no right-click menu at all (Windows keeps cut/copy/paste in it); keyboard shortcuts still work
        [UnmanagedCallersOnly] static int OnContextMenu(IntPtr view, IntPtr menu, IntPtr ev, IntPtr hit, IntPtr data) { return 1; }

        // ---------------------------------------------------------------- dialogs

        List<string> Pick(string title, string filterName, string[] patterns, bool multi)
        {
            IntPtr d = gtk_file_chooser_native_new(title, win, ACTION_OPEN, "_Open", "_Cancel");
            try
            {
                gtk_native_dialog_set_modal(d, 1);
                gtk_file_chooser_set_select_multiple(d, multi ? 1 : 0);
                IntPtr f = gtk_file_filter_new(); gtk_file_filter_set_name(f, filterName);
                foreach (var p in patterns) { gtk_file_filter_add_pattern(f, p); gtk_file_filter_add_pattern(f, p.ToUpperInvariant()); }
                gtk_file_chooser_add_filter(d, f);
                IntPtr all = gtk_file_filter_new(); gtk_file_filter_set_name(all, "All files"); gtk_file_filter_add_pattern(all, "*");
                gtk_file_chooser_add_filter(d, all);
                if (Run(d) != RESPONSE_ACCEPT) return null;
                var files = new List<string>();
                IntPtr list = gtk_file_chooser_get_filenames(d);
                for (IntPtr n = list; n != IntPtr.Zero; n = Marshal.ReadIntPtr(n, IntPtr.Size)) files.Add(TakeStr(Marshal.ReadIntPtr(n)));
                g_slist_free(list);
                ForgetRecent(files);
                return files.Count > 0 ? files : null;
            }
            finally { g_object_unref(d); }
        }

        string SavePath(string title, string name)
        {
            IntPtr d = gtk_file_chooser_native_new(title, win, ACTION_SAVE, "_Save", "_Cancel");
            try
            {
                gtk_native_dialog_set_modal(d, 1);
                gtk_file_chooser_set_do_overwrite_confirmation(d, 1);
                gtk_file_chooser_set_current_name(d, name);
                if (Run(d) != RESPONSE_ACCEPT) return null;
                string path = TakeStr(gtk_file_chooser_get_filename(d));
                if (path != null) ForgetRecent(new[] { path });
                return path;
            }
            finally { g_object_unref(d); }
        }

        string PickFolder(string title)
        {
            IntPtr d = gtk_file_chooser_native_new(title, win, ACTION_FOLDER, "_Choose", "_Cancel");
            try
            {
                gtk_native_dialog_set_modal(d, 1);
                return Run(d) == RESPONSE_ACCEPT ? TakeStr(gtk_file_chooser_get_filename(d)) : null;
            }
            finally { g_object_unref(d); }
        }

        int Run(IntPtr nativeDialog) { modal++; try { return gtk_native_dialog_run(nativeDialog); } finally { modal--; lastInputMs = Environment.TickCount64; } }

        /// <summary>File names (often note titles) are kept out of the desktop's Recent files, as on Windows (F34).</summary>
        static void ForgetRecent(IEnumerable<string> paths)
        {
            IntPtr rm = gtk_recent_manager_get_default();
            foreach (var p in paths) { string uri = TakeStr(g_filename_to_uri(p, IntPtr.Zero, IntPtr.Zero)); if (uri != null) gtk_recent_manager_remove_item(rm, uri, IntPtr.Zero); }
        }

        void Message(string text)
        {
            IntPtr d = gtk_message_dialog_new(win, 1 /* modal */, 1 /* warning */, 1 /* OK */, IntPtr.Zero);
            gtk_message_dialog_set_markup(d, TakeStr(g_markup_escape_text(text, -1)));
            gtk_window_set_title(d, "LocalNote");
            modal++;
            try { gtk_dialog_run(d); } finally { modal--; gtk_widget_destroy(d); }
        }

        // ---------------------------------------------------------------- clipboard

        /// <summary>
        /// Text copied in the app is cleared from the clipboard after a minute or when the app locks, if it's still there. It's
        /// offered with KDE's x-kde-passwordManagerHint = secret, which Klipper and other clipboard managers honour by leaving it
        /// out of their history (as on Windows, where it's kept out of clipboard history).
        /// </summary>
        void CopyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            string[] names = { "UTF8_STRING", "text/plain;charset=utf-8", "STRING", "TEXT", "x-kde-passwordManagerHint" };
            var mem = names.Select(n => Marshal.StringToCoTaskMemUTF8(n)).ToArray();
            var targets = new GtkTargetEntry[names.Length];
            for (int i = 0; i < names.Length; i++) targets[i] = new GtkTargetEntry { Target = mem[i], Info = (uint)(i == names.Length - 1 ? 1 : 0) };
            offered = text;
            try { gtk_clipboard_set_with_data(Clipboard(), targets, (uint)targets.Length, (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, uint, IntPtr, void>)&OnClipGet, (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, void>)&OnClipClear, IntPtr.Zero); }
            finally { foreach (var m in mem) Marshal.FreeCoTaskMem(m); } // GTK copies the target list
            copied = text;
            if (clipTimer != 0) g_source_remove(clipTimer);
            clipTimer = g_timeout_add(CLIPBOARD_CLEAR_MS, (IntPtr)(delegate* unmanaged<IntPtr, int>)&OnClipTimer, IntPtr.Zero);
        }

        [UnmanagedCallersOnly] static int OnClipTimer(IntPtr _) { W.clipTimer = 0; Safe(W.ClearCopied); return 0; }

        string offered; // what another program gets when it pastes, while we own the clipboard
        static readonly byte[] Secret = Encoding.ASCII.GetBytes("secret");

        [UnmanagedCallersOnly]
        static void OnClipGet(IntPtr clipboard, IntPtr selection, uint info, IntPtr data)
        {
            Safe(() =>
            {
                if (info == 1) { fixed (byte* p = Secret) gtk_selection_data_set(selection, gtk_selection_data_get_target(selection), 8, p, Secret.Length); }
                else if (W.offered != null) gtk_selection_data_set_text(selection, W.offered, -1);
            });
        }

        [UnmanagedCallersOnly] static void OnClipClear(IntPtr clipboard, IntPtr data) { W.offered = null; } // someone else owns it now

        void ClearCopied()
        {
            if (clipTimer != 0) { g_source_remove(clipTimer); clipTimer = 0; }
            if (copied == null) return;
            IntPtr cb = Clipboard();
            if (TakeStr(gtk_clipboard_wait_for_text(cb)) == copied) gtk_clipboard_clear(cb); // never wipe what was copied elsewhere since
            copied = null;
        }

        /// <summary>
        /// Selecting text in the page publishes it as the PRIMARY selection (middle-click paste) without any copy, and it stays
        /// there. Dropped when the app hides or closes; only clears it if it's still ours.
        /// </summary>
        static void ClearPrimary() { gtk_clipboard_clear(gtk_clipboard_get(gdk_atom_intern("PRIMARY", 0))); }

        static IntPtr Clipboard() { return gtk_clipboard_get(gdk_atom_intern("CLIPBOARD", 0)); }

        // ---------------------------------------------------------------- IHost

        public void SaveFile(string name, string mime)
        {
            Ui(() =>
            {
                string path = SavePath("Export", name);
                if (path != null) vault.WriteExport(path);
                else { vault.CancelExport(); Notify("__exportDone", false); }
            });
        }

        /// <summary>A hidden, script-free WebKit view renders the export page, then prints it straight to a PDF file (A4).</summary>
        public void PrintHtml(string title, string html)
        {
            Ui(() =>
            {
                if (printWin != IntPtr.Zero) return; // one at a time
                string path = SavePath("Export as PDF", title + ".pdf");
                if (path == null) return;
                printHtml = html; printPath = path;
                printWin = gtk_offscreen_window_new();
                printView = webkit_web_view_new_with_context(ctx);
                LockDown(webkit_web_view_get_settings(printView), false);
                Connect(printView, "decide-policy", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, int, IntPtr, int>)&OnDecide);
                Connect(printView, "load-changed", (IntPtr)(delegate* unmanaged<IntPtr, int, IntPtr, void>)&OnPrintLoaded);
                gtk_container_add(printWin, printView);
                gtk_widget_show_all(printWin);
                webkit_web_view_load_uri(printView, PrintUrl);
            });
        }

        [UnmanagedCallersOnly]
        static void OnPrintLoaded(IntPtr v, int ev, IntPtr data)
        {
            if (ev != LOAD_FINISHED) return;
            Safe(() =>
            {
                IntPtr ps = gtk_print_settings_new();
                gtk_print_settings_set_printer(ps, "Print to File");
                gtk_print_settings_set(ps, "output-file-format", "pdf");
                gtk_print_settings_set(ps, "output-uri", TakeStr(g_filename_to_uri(W.printPath, IntPtr.Zero, IntPtr.Zero)));
                IntPtr setup = gtk_page_setup_new(), a4 = gtk_paper_size_new("iso_a4");
                gtk_page_setup_set_paper_size_and_default_margins(setup, a4);
                gtk_paper_size_free(a4);
                IntPtr op = webkit_print_operation_new(v);
                webkit_print_operation_set_print_settings(op, ps);
                webkit_print_operation_set_page_setup(op, setup);
                g_object_unref(ps); g_object_unref(setup);
                Connect(op, "finished", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, void>)&OnPrintFinished);
                Connect(op, "failed", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, void>)&OnPrintFailed);
                webkit_print_operation_print(op);
            });
        }

        bool printFailed;
        [UnmanagedCallersOnly] static void OnPrintFailed(IntPtr op, IntPtr error, IntPtr data) { W.printFailed = true; }

        [UnmanagedCallersOnly]
        static void OnPrintFinished(IntPtr op, IntPtr data)
        {
            Safe(() =>
            {
                bool ok = !W.printFailed && File.Exists(W.printPath) && new FileInfo(W.printPath).Length > 0;
                W.printFailed = false; W.printHtml = null;
                g_object_unref(op);
                Ui(() =>
                {
                    if (W.printWin != IntPtr.Zero) gtk_widget_destroy(W.printWin);
                    W.printWin = W.printView = IntPtr.Zero;
                    if (!ok) W.Message("The PDF couldn't be saved.");
                });
            });
        }

        public void PickTransferFolder()
        {
            Ui(() =>
            {
                string dir = PickFolder("Choose a folder for the transfer files (for example a USB stick)");
                if (dir != null) vault.WriteTransferTo(dir); else Notify("__transferSaved", false);
            });
        }

        public void SetTransferMode(bool on) { }

        public void ThemeChanged(string pref)
        {
            Ui(ApplyBackground);
            Notify("__bridgeState", new Dictionary<string, object> { { "theme", pref } });
        }

        public void MoveApp() { Notify("__moveCancelled"); } // Linux: move the file yourself; nothing is tied to its place
        public void FileOpApproved() { }

        public void DeleteApp()
        {
            vault.Post(() => { AppGuard.Uninstall(vault); Ui(() => { closingForReal = true; gtk_widget_destroy(win); }); });
        }

        public void Unlocked() { hiddenSent = false; backgroundSince = null; lastInputMs = Environment.TickCount64; }

        /// <summary>
        /// Locked after an unlock. The PIN and note text may still be in this process's and WebKit's memory (strings can't be
        /// wiped). Start a fresh copy, which opens locked in the same place, and exit, so the memory goes back to the system.
        /// </summary>
        public void Relocked() { Ui(Relaunch); }

        void Relaunch()
        {
            if (closingForReal) return;
            if (modal > 0) { g_timeout_add(2000, (IntPtr)(delegate* unmanaged<IntPtr, int>)&OnRelaunchRetry, IntPtr.Zero); return; } // one of our dialogs is open
            int x, y, w, h;
            gtk_window_get_position(win, out x, out y); gtk_window_get_size(win, out w, out h);
            IntPtr gw = gtk_widget_get_window(win);
            string state = gw != IntPtr.Zero && (gdk_window_get_state(gw) & GDK_WINDOW_STATE_ICONIFIED) != 0 ? "min" : gtk_window_is_maximized(win) != 0 ? "max" : "normal";
            try
            {
                var psi = new ProcessStartInfo(AppGuard.ExePath) { UseShellExecute = false };
                foreach (var a in new[] { "--relaunch", state, x + "," + y + "," + w + "," + h, gtk_window_is_active(win) != 0 ? "1" : "0" }) psi.ArgumentList.Add(a);
                Process.Start(psi).Dispose();
            }
            catch { return; } // stay open (locked) rather than vanish
            closingForReal = true;
            gtk_widget_destroy(win);
        }

        [UnmanagedCallersOnly] static int OnRelaunchRetry(IntPtr _) { Safe(W.Relaunch); return 0; }

        void Restore(string state, string bounds, bool front)
        {
            int[] p; try { p = bounds.Split(',').Select(int.Parse).ToArray(); } catch { p = new int[0]; }
            if (p.Length == 4 && p[2] >= 420 && p[3] >= 560) { gtk_window_set_default_size(win, p[2], p[3]); gtk_window_move(win, p[0], p[1]); } // ignored on Wayland, which places windows itself
            if (!front) gtk_window_set_focus_on_map(win, 0);
        }

        // ---------------------------------------------------------------- locking

        void AppHidden()
        {
            if (hiddenSent) return;
            hiddenSent = true;
            ClearCopied();
            ClearPrimary();
            Notify("__appHidden");
            if (safetyTimer != 0) g_source_remove(safetyTimer);
            safetyTimer = g_timeout_add(SAFETY_LOCK_MS, (IntPtr)(delegate* unmanaged<IntPtr, int>)&OnSafetyLock, IntPtr.Zero); // drop the key a few seconds later regardless
        }

        [UnmanagedCallersOnly] static int OnSafetyLock(IntPtr _) { W.safetyTimer = 0; Safe(W.vault.LockAsync); return 0; }

        /// <summary>Every second: minimised, in the background for a minute, or idle for the chosen minutes → lock.</summary>
        [UnmanagedCallersOnly]
        static int OnTick(IntPtr _)
        {
            Safe(() =>
            {
                var w = W;
                if (w.closingForReal || !w.vault.Unlocked) { w.backgroundSince = null; return; }
                long now = Environment.TickCount64;
                IntPtr gw = gtk_widget_get_window(w.win);
                bool minimised = gw != IntPtr.Zero && (gdk_window_get_state(gw) & GDK_WINDOW_STATE_ICONIFIED) != 0;
                if (gtk_window_is_active(w.win) != 0 || w.modal > 0) w.backgroundSince = null; else if (w.backgroundSince == null) w.backgroundSince = now;
                bool background = w.backgroundSince != null && now - w.backgroundSince.Value >= BACKGROUND_LOCK_MS;
                if (minimised || background || now - w.lastInputMs >= w.vault.IdleMinutes * 60000L) w.AppHidden();
            });
            return 1; // keep ticking
        }

        /// <summary>Key, mouse, scroll and touch input in the window keeps it awake (the idle lock).</summary>
        [UnmanagedCallersOnly]
        static int OnEvent(IntPtr widget, IntPtr ev, IntPtr data)
        {
            int type = *(int*)ev; // GdkEventType: motion 3, button press 4, key press 8, scroll 31, touch 37-39
            if (type == 3 || type == 4 || type == 8 || type == 31 || (type >= 37 && type <= 39)) W.lastInputMs = Environment.TickCount64;
            return 0;
        }

        /// <summary>Screen locked or screensaver on (GNOME, KDE and others), or the computer going to sleep: hide and lock.</summary>
        void WatchSystem()
        {
            IntPtr cb = (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, void>)&OnBusSignal;
            IntPtr session = g_bus_get_sync(2, IntPtr.Zero, IntPtr.Zero), system = g_bus_get_sync(1, IntPtr.Zero, IntPtr.Zero);
            if (session != IntPtr.Zero)
                foreach (var iface in new[] { "org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver", "org.cinnamon.ScreenSaver", "org.mate.ScreenSaver" })
                    g_dbus_connection_signal_subscribe(session, IntPtr.Zero, iface, "ActiveChanged", IntPtr.Zero, IntPtr.Zero, 0, cb, IntPtr.Zero, IntPtr.Zero);
            if (system != IntPtr.Zero)
            {
                g_dbus_connection_signal_subscribe(system, IntPtr.Zero, "org.freedesktop.login1.Manager", "PrepareForSleep", IntPtr.Zero, IntPtr.Zero, 0, cb, IntPtr.Zero, IntPtr.Zero);
                g_dbus_connection_signal_subscribe(system, IntPtr.Zero, "org.freedesktop.login1.Session", "Lock", IntPtr.Zero, IntPtr.Zero, 0, cb, IntPtr.Zero, IntPtr.Zero);
            }
            if (colorSettings == IntPtr.Zero) colorSettings = GnomeInterfaceSettings();
            if (colorSettings != IntPtr.Zero) Connect(colorSettings, "changed::color-scheme", (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, IntPtr, void>)&OnColorScheme);
        }

        [UnmanagedCallersOnly]
        static void OnBusSignal(IntPtr conn, IntPtr sender, IntPtr path, IntPtr iface, IntPtr signal, IntPtr parameters, IntPtr data)
        {
            Safe(() =>
            {
                bool on = true; // "Lock" has no argument
                if (parameters != IntPtr.Zero && Str(g_variant_get_type_string(parameters)) == "(b)")
                {
                    IntPtr b = g_variant_get_child_value(parameters, 0);
                    on = g_variant_get_boolean(b) != 0;
                    g_variant_unref(b);
                }
                if (on && W.vault.Unlocked) W.AppHidden();
            });
        }

        [UnmanagedCallersOnly]
        static int OnDelete(IntPtr widget, IntPtr ev, IntPtr data)
        {
            var w = W;
            if (w.closingForReal) return 0;
            // Let the page save and lock first, as on Android when the app is left.
            w.closingForReal = true;
            w.Notify("__appHidden");
            g_timeout_add(700, (IntPtr)(delegate* unmanaged<IntPtr, int>)&OnCloseNow, IntPtr.Zero);
            return 1;
        }

        void Close() { closingForReal = true; gtk_widget_destroy(win); }

        [UnmanagedCallersOnly] static int OnCloseNow(IntPtr _) { Safe(() => gtk_widget_destroy(W.win)); return 0; }

        [UnmanagedCallersOnly]
        static void OnDestroy(IntPtr widget, IntPtr data)
        {
            Safe(() =>
            {
                var w = W;
                w.closedView = true;
                w.ClearCopied();
                ClearPrimary();
                var drained = new System.Threading.ManualResetEventSlim(false);
                w.vault.Post(() => drained.Set());
                w.vault.LockAsync();
                drained.Wait(5000); // let pending saves finish
            });
            gtk_main_quit();
        }

        // ---------------------------------------------------------------- theme

        static IntPtr GnomeInterfaceSettings()
        {
            IntPtr src = g_settings_schema_source_get_default();
            if (src == IntPtr.Zero) return IntPtr.Zero;
            IntPtr schema = g_settings_schema_source_lookup(src, "org.gnome.desktop.interface", 1);
            if (schema == IntPtr.Zero) return IntPtr.Zero;
            bool has = g_settings_schema_has_key(schema, "color-scheme") != 0;
            g_settings_schema_unref(schema);
            return has ? g_settings_new("org.gnome.desktop.interface") : IntPtr.Zero; // g_settings_new aborts on a missing schema: checked first
        }

        [UnmanagedCallersOnly]
        static void OnColorScheme(IntPtr settings, IntPtr key, IntPtr data)
        {
            Safe(() =>
            {
                W.ApplyBackground();
                bool dark = W.SysDark();
                W.Notify("__bridgeState", new Dictionary<string, object> { { "sysDark", dark } });
                W.Notify("__sysTheme", dark);
            });
        }

        /// <summary>The desktop's dark mode: GNOME's color-scheme, else a GTK theme with "dark" in its name or the prefer-dark setting.</summary>
        bool SysDark()
        {
            if (colorSettings == IntPtr.Zero) colorSettings = GnomeInterfaceSettings();
            if (colorSettings != IntPtr.Zero && TakeStr(g_settings_get_string(colorSettings, "color-scheme")) == "prefer-dark") return true;
            IntPtr gs = gtk_settings_get_default();
            if (gs == IntPtr.Zero) return false;
            var v = new GValue();
            g_value_init(ref v, G_TYPE_BOOLEAN);
            g_object_get_property(gs, "gtk-application-prefer-dark-theme", ref v);
            bool prefer = g_value_get_boolean(ref v) != 0;
            g_value_unset(ref v);
            if (prefer) return true;
            v = new GValue();
            g_value_init(ref v, G_TYPE_STRING);
            g_object_get_property(gs, "gtk-theme-name", ref v);
            string theme = Str(g_value_get_string(ref v));
            g_value_unset(ref v);
            return theme != null && theme.IndexOf("dark", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        void ApplyBackground()
        {
            string p = vault.ThemePref();
            bool dark = p == "dark" || (p != "light" && SysDark());
            var c = dark ? new GdkRGBA { R = 0x19 / 255.0, G = 0x19 / 255.0, B = 0x19 / 255.0, A = 1 } : new GdkRGBA { R = 1, G = 1, B = 1, A = 1 };
            webkit_web_view_set_background_color(view, ref c);
        }
    }
}

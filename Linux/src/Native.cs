using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;

namespace LocalNote
{
    /// <summary>
    /// The GTK 3, WebKitGTK, GLib and gdk-pixbuf calls the Linux window uses. Plain C functions only (strings as UTF-8, callbacks
    /// as function pointers to [UnmanagedCallersOnly] methods), so nothing beyond the distro's own libraries is needed.
    /// WebKitGTK: the 4.1 API (libsoup 3, Ubuntu 22.04+, Debian 12+, Fedora 36+), falling back to 4.0 on older systems.
    /// </summary>
    static unsafe class N
    {
        const string GLib = "libglib-2.0.so.0", GObject = "libgobject-2.0.so.0", Gio = "libgio-2.0.so.0", Gtk = "libgtk-3.so.0", Gdk = "libgdk-3.so.0",
            WebKit = "libwebkit2gtk-4.1.so.0", Jsc = "libjavascriptcoregtk-4.1.so.0", Pixbuf = "libgdk_pixbuf-2.0.so.0";
        const UnmanagedType U8 = UnmanagedType.LPUTF8Str;

        /// <summary>Once, before any GTK/WebKit call.</summary>
        public static void Init()
        {
            // libwebkit2gtk-4.1 and -4.0 have the same C API for everything used here; pick whichever is installed, consistently.
            var alt = new Dictionary<string, string> { { WebKit, "libwebkit2gtk-4.0.so.37" }, { Jsc, "libjavascriptcoregtk-4.0.so.18" } };
            bool old = false;
            NativeLibrary.SetDllImportResolver(typeof(N).Assembly, (name, asm, path) =>
            {
                if (!alt.ContainsKey(name)) return IntPtr.Zero;
                IntPtr h;
                if (!old && NativeLibrary.TryLoad(name, out h)) return h;
                if (name == WebKit && !old && NativeLibrary.TryLoad(alt[name], out h)) { old = true; return h; }
                return old && NativeLibrary.TryLoad(alt[name], out h) ? h : IntPtr.Zero;
            });
        }

        public static string Str(IntPtr p) { return p == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(p); }
        public static string TakeStr(IntPtr p) { try { return Str(p); } finally { if (p != IntPtr.Zero) g_free(p); } }

        // ---------------------------------------------------------------- GLib / GObject / GIO
        [DllImport(GLib)] public static extern void g_free(IntPtr p);
        [DllImport(GLib)] public static extern uint g_idle_add(IntPtr fn, IntPtr data);
        [DllImport(GLib)] public static extern uint g_timeout_add(uint ms, IntPtr fn, IntPtr data);
        [DllImport(GLib)] public static extern int g_source_remove(uint id);
        [DllImport(GLib)] public static extern void g_slist_free(IntPtr list);
        [DllImport(GLib)] public static extern uint g_quark_from_string([MarshalAs(U8)] string s);
        [DllImport(GLib)] public static extern IntPtr g_error_new_literal(uint domain, int code, [MarshalAs(U8)] string msg);
        [DllImport(GLib)] public static extern void g_error_free(IntPtr e);
        [DllImport(GLib)] public static extern IntPtr g_markup_escape_text([MarshalAs(U8)] string s, nint len);
        [DllImport(GLib)] public static extern IntPtr g_filename_to_uri([MarshalAs(U8)] string file, IntPtr host, IntPtr error);
        [DllImport(GLib)] public static extern IntPtr g_bytes_new(byte* data, nuint size);
        [DllImport(GLib)] public static extern void g_bytes_unref(IntPtr b);
        [DllImport(GLib)] public static extern IntPtr g_variant_get_type_string(IntPtr v);
        [DllImport(GLib)] public static extern IntPtr g_variant_get_child_value(IntPtr v, nuint i);
        [DllImport(GLib)] public static extern int g_variant_get_boolean(IntPtr v);
        [DllImport(GLib)] public static extern void g_variant_unref(IntPtr v);

        [DllImport(GObject)] public static extern nuint g_signal_connect_data(IntPtr instance, [MarshalAs(U8)] string signal, IntPtr handler, IntPtr data, IntPtr destroy, int flags);
        [DllImport(GObject)] public static extern IntPtr g_object_ref(IntPtr o);
        [DllImport(GObject)] public static extern void g_object_unref(IntPtr o);
        [StructLayout(LayoutKind.Sequential)] public struct GValue { public nuint Type; public long D1, D2; }
        public const nuint G_TYPE_BOOLEAN = 5 << 2, G_TYPE_STRING = 16 << 2;
        [DllImport(GObject)] public static extern IntPtr g_value_init(ref GValue v, nuint type);
        [DllImport(GObject)] public static extern void g_value_unset(ref GValue v);
        [DllImport(GObject)] public static extern IntPtr g_value_get_string(ref GValue v);
        [DllImport(GObject)] public static extern int g_value_get_boolean(ref GValue v);
        [DllImport(GObject)] public static extern void g_object_get_property(IntPtr o, [MarshalAs(U8)] string name, ref GValue v);

        public static void Connect(IntPtr instance, string signal, IntPtr fn) { g_signal_connect_data(instance, signal, fn, IntPtr.Zero, IntPtr.Zero, 0); }

        [DllImport(Gio)] public static extern IntPtr g_memory_input_stream_new_from_bytes(IntPtr bytes);
        [DllImport(Gio)] public static extern IntPtr g_bus_get_sync(int type, IntPtr cancellable, IntPtr error);
        [DllImport(Gio)] public static extern uint g_dbus_connection_signal_subscribe(IntPtr conn, IntPtr sender, [MarshalAs(U8)] string iface, [MarshalAs(U8)] string member, IntPtr path, IntPtr arg0, int flags, IntPtr callback, IntPtr data, IntPtr free);
        [DllImport(Gio)] public static extern IntPtr g_settings_schema_source_get_default();
        [DllImport(Gio)] public static extern IntPtr g_settings_schema_source_lookup(IntPtr src, [MarshalAs(U8)] string id, int recursive);
        [DllImport(Gio)] public static extern int g_settings_schema_has_key(IntPtr schema, [MarshalAs(U8)] string key);
        [DllImport(Gio)] public static extern void g_settings_schema_unref(IntPtr schema);
        [DllImport(Gio)] public static extern IntPtr g_settings_new([MarshalAs(U8)] string id);
        [DllImport(Gio)] public static extern IntPtr g_settings_get_string(IntPtr s, [MarshalAs(U8)] string key);

        // ---------------------------------------------------------------- GTK / GDK
        [DllImport(Gtk)] public static extern int gtk_init_check(IntPtr argc, IntPtr argv);
        [DllImport(Gtk)] public static extern void gtk_main();
        [DllImport(Gtk)] public static extern void gtk_main_quit();
        [DllImport(Gtk)] public static extern IntPtr gtk_window_new(int type);
        [DllImport(Gtk)] public static extern IntPtr gtk_offscreen_window_new();
        [DllImport(Gtk)] public static extern void gtk_window_set_title(IntPtr w, [MarshalAs(U8)] string title);
        [DllImport(Gtk)] public static extern void gtk_window_set_icon_name(IntPtr w, [MarshalAs(U8)] string name);
        [DllImport(Gtk)] public static extern void gtk_window_set_default_size(IntPtr w, int width, int height);
        [DllImport(Gtk)] public static extern void gtk_window_move(IntPtr w, int x, int y);
        [DllImport(Gtk)] public static extern void gtk_window_get_position(IntPtr w, out int x, out int y);
        [DllImport(Gtk)] public static extern void gtk_window_get_size(IntPtr w, out int width, out int height);
        [DllImport(Gtk)] public static extern void gtk_window_maximize(IntPtr w);
        [DllImport(Gtk)] public static extern void gtk_window_iconify(IntPtr w);
        [DllImport(Gtk)] public static extern void gtk_window_present(IntPtr w);
        [DllImport(Gtk)] public static extern int gtk_window_is_active(IntPtr w);
        [DllImport(Gtk)] public static extern int gtk_window_is_maximized(IntPtr w);
        [DllImport(Gtk)] public static extern void gtk_window_set_focus_on_map(IntPtr w, int on);
        [DllImport(Gtk)] public static extern void gtk_widget_set_size_request(IntPtr w, int width, int height);
        [DllImport(Gtk)] public static extern void gtk_container_add(IntPtr c, IntPtr w);
        [DllImport(Gtk)] public static extern void gtk_widget_show_all(IntPtr w);
        [DllImport(Gtk)] public static extern void gtk_widget_destroy(IntPtr w);
        [DllImport(Gtk)] public static extern IntPtr gtk_widget_get_window(IntPtr w);
        [DllImport(Gdk)] public static extern int gdk_window_get_state(IntPtr w);
        [DllImport(Gdk)] public static extern IntPtr gdk_atom_intern([MarshalAs(U8)] string name, int onlyIfExists);
        public const int GDK_WINDOW_STATE_ICONIFIED = 1 << 1;

        [DllImport(Gtk)] public static extern IntPtr gtk_file_chooser_native_new([MarshalAs(U8)] string title, IntPtr parent, int action, [MarshalAs(U8)] string accept, [MarshalAs(U8)] string cancel);
        [DllImport(Gtk)] public static extern int gtk_native_dialog_run(IntPtr d);
        [DllImport(Gtk)] public static extern void gtk_native_dialog_set_modal(IntPtr d, int modal);
        [DllImport(Gtk)] public static extern void gtk_file_chooser_set_select_multiple(IntPtr c, int on);
        [DllImport(Gtk)] public static extern void gtk_file_chooser_set_current_name(IntPtr c, [MarshalAs(U8)] string name);
        [DllImport(Gtk)] public static extern void gtk_file_chooser_set_do_overwrite_confirmation(IntPtr c, int on);
        [DllImport(Gtk)] public static extern IntPtr gtk_file_chooser_get_filenames(IntPtr c);
        [DllImport(Gtk)] public static extern IntPtr gtk_file_chooser_get_filename(IntPtr c);
        [DllImport(Gtk)] public static extern void gtk_file_chooser_add_filter(IntPtr c, IntPtr f);
        [DllImport(Gtk)] public static extern IntPtr gtk_file_filter_new();
        [DllImport(Gtk)] public static extern void gtk_file_filter_set_name(IntPtr f, [MarshalAs(U8)] string name);
        [DllImport(Gtk)] public static extern void gtk_file_filter_add_pattern(IntPtr f, [MarshalAs(U8)] string pattern);
        public const int ACTION_OPEN = 0, ACTION_SAVE = 1, ACTION_FOLDER = 2, RESPONSE_ACCEPT = -3;
        [DllImport(Gtk)] public static extern IntPtr gtk_recent_manager_get_default();
        [DllImport(Gtk)] public static extern int gtk_recent_manager_remove_item(IntPtr m, [MarshalAs(U8)] string uri, IntPtr error);

        // Variadic in C; called with a NULL format only, then the text is set with set_markup.
        [DllImport(Gtk)] public static extern IntPtr gtk_message_dialog_new(IntPtr parent, int flags, int type, int buttons, IntPtr formatNull);
        [DllImport(Gtk)] public static extern void gtk_message_dialog_set_markup(IntPtr d, [MarshalAs(U8)] string markup);
        [DllImport(Gtk)] public static extern int gtk_dialog_run(IntPtr d);

        [DllImport(Gtk)] public static extern IntPtr gtk_clipboard_get(IntPtr selection);
        [DllImport(Gtk)] public static extern void gtk_clipboard_set_text(IntPtr cb, [MarshalAs(U8)] string text, int len);
        [DllImport(Gtk)] public static extern IntPtr gtk_clipboard_wait_for_text(IntPtr cb);
        [DllImport(Gtk)] public static extern void gtk_clipboard_clear(IntPtr cb);
        [StructLayout(LayoutKind.Sequential)] public struct GtkTargetEntry { public IntPtr Target; public uint Flags, Info; }
        [DllImport(Gtk)] public static extern int gtk_clipboard_set_with_data(IntPtr cb, GtkTargetEntry[] targets, uint n, IntPtr get, IntPtr clear, IntPtr data);
        [DllImport(Gtk)] public static extern IntPtr gtk_selection_data_get_target(IntPtr sel);
        [DllImport(Gtk)] public static extern void gtk_selection_data_set(IntPtr sel, IntPtr type, int format, byte* data, int len);
        [DllImport(Gtk)] public static extern int gtk_selection_data_set_text(IntPtr sel, [MarshalAs(U8)] string text, int len);
        [DllImport(Gtk)] public static extern IntPtr gtk_settings_get_default();

        [DllImport(Gtk)] public static extern IntPtr gtk_print_settings_new();
        [DllImport(Gtk)] public static extern void gtk_print_settings_set(IntPtr s, [MarshalAs(U8)] string key, [MarshalAs(U8)] string value);
        [DllImport(Gtk)] public static extern void gtk_print_settings_set_printer(IntPtr s, [MarshalAs(U8)] string printer);
        [DllImport(Gtk)] public static extern IntPtr gtk_page_setup_new();
        [DllImport(Gtk)] public static extern IntPtr gtk_paper_size_new([MarshalAs(U8)] string name);
        [DllImport(Gtk)] public static extern void gtk_paper_size_free(IntPtr p);
        [DllImport(Gtk)] public static extern void gtk_page_setup_set_paper_size_and_default_margins(IntPtr s, IntPtr size);

        // ---------------------------------------------------------------- WebKitGTK
        [DllImport(WebKit)] public static extern IntPtr webkit_web_context_new_ephemeral();
        [DllImport(WebKit)] public static extern void webkit_web_context_set_cache_model(IntPtr c, int model);
        [DllImport(WebKit)] public static extern void webkit_web_context_register_uri_scheme(IntPtr c, [MarshalAs(U8)] string scheme, IntPtr cb, IntPtr data, IntPtr destroy);
        [DllImport(WebKit)] public static extern IntPtr webkit_web_context_get_security_manager(IntPtr c);
        [DllImport(WebKit)] public static extern void webkit_security_manager_register_uri_scheme_as_secure(IntPtr m, [MarshalAs(U8)] string scheme);
        [DllImport(WebKit)] public static extern IntPtr webkit_web_view_new_with_context(IntPtr c);
        [DllImport(WebKit)] public static extern IntPtr webkit_web_view_get_user_content_manager(IntPtr v);
        [DllImport(WebKit)] public static extern IntPtr webkit_web_view_get_settings(IntPtr v);
        [DllImport(WebKit)] public static extern void webkit_web_view_load_uri(IntPtr v, [MarshalAs(U8)] string uri);
        [DllImport(WebKit)] public static extern IntPtr webkit_web_view_get_uri(IntPtr v);
        [DllImport(WebKit)] public static extern void webkit_web_view_run_javascript(IntPtr v, [MarshalAs(U8)] string script, IntPtr cancellable, IntPtr cb, IntPtr data);
        [StructLayout(LayoutKind.Sequential)] public struct GdkRGBA { public double R, G, B, A; }
        [DllImport(WebKit)] public static extern void webkit_web_view_set_background_color(IntPtr v, ref GdkRGBA c);
        [DllImport(WebKit)] public static extern int webkit_user_content_manager_register_script_message_handler(IntPtr m, [MarshalAs(U8)] string name);
        [DllImport(WebKit)] public static extern IntPtr webkit_user_script_new([MarshalAs(U8)] string source, int frames, int time, IntPtr allow, IntPtr block);
        [DllImport(WebKit)] public static extern void webkit_user_content_manager_add_script(IntPtr m, IntPtr script);
        [DllImport(WebKit)] public static extern void webkit_user_script_unref(IntPtr s);
        [DllImport(WebKit)] public static extern IntPtr webkit_javascript_result_get_js_value(IntPtr r);
        [DllImport(Jsc)] public static extern IntPtr jsc_value_to_string(IntPtr v);
        [DllImport(WebKit)] public static extern IntPtr webkit_uri_scheme_request_get_uri(IntPtr r);
        [DllImport(WebKit)] public static extern void webkit_uri_scheme_request_finish(IntPtr r, IntPtr stream, long len, [MarshalAs(U8)] string mime);
        [DllImport(WebKit)] public static extern void webkit_uri_scheme_request_finish_error(IntPtr r, IntPtr error);
        [DllImport(WebKit)] public static extern IntPtr webkit_navigation_policy_decision_get_navigation_action(IntPtr d);
        [DllImport(WebKit)] public static extern IntPtr webkit_navigation_action_get_request(IntPtr a);
        [DllImport(WebKit)] public static extern IntPtr webkit_uri_request_get_uri(IntPtr r);
        [DllImport(WebKit)] public static extern void webkit_policy_decision_ignore(IntPtr d);
        [DllImport(WebKit)] public static extern int webkit_response_policy_decision_is_mime_type_supported(IntPtr d);
        [DllImport(WebKit)] public static extern IntPtr webkit_print_operation_new(IntPtr v);
        [DllImport(WebKit)] public static extern void webkit_print_operation_set_print_settings(IntPtr op, IntPtr s);
        [DllImport(WebKit)] public static extern void webkit_print_operation_set_page_setup(IntPtr op, IntPtr s);
        [DllImport(WebKit)] public static extern void webkit_print_operation_print(IntPtr op);
        public const int POLICY_NAVIGATION = 0, POLICY_NEW_WINDOW = 1, POLICY_RESPONSE = 2, LOAD_FINISHED = 3;

        // WebKitSettings: each is its own function. Unknown ones (older WebKitGTK) are skipped.
        public static void Setting(IntPtr settings, string name, bool on)
        {
            try
            {
                IntPtr lib = NativeLibrary.Load(WebKit, typeof(N).Assembly, null);
                IntPtr fn;
                if (NativeLibrary.TryGetExport(lib, "webkit_settings_set_" + name, out fn)) ((delegate* unmanaged<IntPtr, int, void>)fn)(settings, on ? 1 : 0);
            }
            catch (DllNotFoundException) { throw; }
            catch { }
        }

        // ---------------------------------------------------------------- gdk-pixbuf
        [DllImport(Pixbuf)] public static extern IntPtr gdk_pixbuf_loader_new();
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_loader_write(IntPtr l, byte* buf, nuint count, out IntPtr error);
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_loader_close(IntPtr l, out IntPtr error);
        [DllImport(Pixbuf)] public static extern IntPtr gdk_pixbuf_loader_get_pixbuf(IntPtr l);
        [DllImport(Pixbuf)] public static extern IntPtr gdk_pixbuf_apply_embedded_orientation(IntPtr p);
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_get_width(IntPtr p);
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_get_height(IntPtr p);
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_get_has_alpha(IntPtr p);
        [DllImport(Pixbuf)] public static extern IntPtr gdk_pixbuf_scale_simple(IntPtr p, int w, int h, int interp);
        [DllImport(Pixbuf)] public static extern IntPtr gdk_pixbuf_new(int colorspace, int alpha, int bits, int w, int h);
        [DllImport(Pixbuf)] public static extern void gdk_pixbuf_fill(IntPtr p, uint rgba);
        [DllImport(Pixbuf)] public static extern void gdk_pixbuf_composite(IntPtr src, IntPtr dest, int x, int y, int w, int h, double ox, double oy, double sx, double sy, int interp, int alpha);
        [DllImport(Pixbuf)] public static extern int gdk_pixbuf_save_to_bufferv(IntPtr p, out IntPtr buffer, out nuint size, [MarshalAs(U8)] string type, IntPtr[] keys, IntPtr[] values, out IntPtr error);
        public const int INTERP_BILINEAR = 2, INTERP_HYPER = 3;
    }
}

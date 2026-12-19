using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace LocalNote
{
    /// <summary>
    /// Windows' open and save dialogs with FOS_DONTADDTORECENT (folder pickers don't record anything). WinForms' dialogs can't set it, and without it every file
    /// picked or saved goes into Recent Items, Quick Access and the app's jump list: an export is named after the note, so
    /// note titles stayed on disk in plain text (%APPDATA%\Microsoft\Windows\Recent) after the vault locked.
    /// </summary>
    static class FileDialogs
    {
        const uint FOS_OVERWRITEPROMPT = 0x2, FOS_FORCEFILESYSTEM = 0x40, FOS_ALLOWMULTISELECT = 0x200,
            FOS_PATHMUSTEXIST = 0x800, FOS_FILEMUSTEXIST = 0x1000, FOS_DONTADDTORECENT = 0x2000000;
        const int ERROR_CANCELLED = unchecked((int)0x800704C7);

        /// <summary>filter: WinForms style, "Name|*.a;*.b|Name|*.c". Null if cancelled.</summary>
        public static List<string> Open(IWin32Window owner, string title, string filter, bool multi)
        {
            var d = (IFileOpenDialog)new FileOpenDialogCo();
            try
            {
                Setup(d, title, filter, FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | (multi ? FOS_ALLOWMULTISELECT : 0));
                if (!Show(d, owner)) return null;
                IShellItemArray items; d.GetResults(out items);
                uint n; items.GetCount(out n);
                var r = new List<string>();
                for (uint i = 0; i < n; i++) { IShellItem it; items.GetItemAt(i, out it); r.Add(PathOf(it)); }
                return r;
            }
            finally { Marshal.ReleaseComObject(d); }
        }

        public static string Save(IWin32Window owner, string title, string filter, string fileName)
        {
            var d = (IFileDialog)new FileSaveDialogCo();
            try
            {
                Setup(d, title, filter, FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
                d.SetFileName(fileName);
                string ext = System.IO.Path.GetExtension(fileName);
                if (ext.Length > 1) d.SetDefaultExtension(ext.Substring(1));
                if (!Show(d, owner)) return null;
                IShellItem it; d.GetResult(out it);
                return PathOf(it);
            }
            finally { Marshal.ReleaseComObject(d); }
        }

        static void Setup(IFileDialog d, string title, string filter, uint options)
        {
            uint o; d.GetOptions(out o);
            d.SetOptions(o | options | FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT);
            d.SetTitle(title);
            string[] p = filter.Split('|');
            var specs = new COMDLG_FILTERSPEC[p.Length / 2];
            for (int i = 0; i < specs.Length; i++) specs[i] = new COMDLG_FILTERSPEC { pszName = p[2 * i], pszSpec = p[2 * i + 1] };
            d.SetFileTypes((uint)specs.Length, specs);
        }

        static bool Show(IFileDialog d, IWin32Window owner)
        {
            int hr = d.Show(owner == null ? IntPtr.Zero : owner.Handle);
            if (hr == ERROR_CANCELLED) return false;
            Marshal.ThrowExceptionForHR(hr);
            return true;
        }

        static string PathOf(IShellItem it)
        {
            IntPtr s; it.GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, out s);
            try { return Marshal.PtrToStringUni(s); } finally { Marshal.FreeCoTaskMem(s); }
        }

        [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")] class FileOpenDialogCo { }
        [ComImport, Guid("C0B4E2F3-BA21-4773-8DBA-335EC946EB8B")] class FileSaveDialogCo { }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct COMDLG_FILTERSPEC { [MarshalAs(UnmanagedType.LPWStr)] public string pszName; [MarshalAs(UnmanagedType.LPWStr)] public string pszSpec; }

        [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IFileDialog
        {
            [PreserveSig] int Show(IntPtr parent);
            void SetFileTypes(uint n, [MarshalAs(UnmanagedType.LPArray)] COMDLG_FILTERSPEC[] specs);
            void SetFileTypeIndex(uint i);
            void GetFileTypeIndex(out uint i);
            void Advise(IntPtr events, out uint cookie);
            void Unadvise(uint cookie);
            void SetOptions(uint fos);
            void GetOptions(out uint fos);
            void SetDefaultFolder(IShellItem si);
            void SetFolder(IShellItem si);
            void GetFolder(out IShellItem si);
            void GetCurrentSelection(out IShellItem si);
            void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
            void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
            void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
            void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
            void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
            void GetResult(out IShellItem si);
            void AddPlace(IShellItem si, int fdap);
            void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string ext);
            void Close(int hr);
            void SetClientGuid(ref Guid guid);
            void ClearClientData();
            void SetFilter(IntPtr filter);
        }

        [ComImport, Guid("d57c7288-d4ad-4768-be02-9d969532d960"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IFileOpenDialog : IFileDialog
        {
            // IFileDialog's methods again: COM interop needs the whole vtable in order
            [PreserveSig] new int Show(IntPtr parent);
            new void SetFileTypes(uint n, [MarshalAs(UnmanagedType.LPArray)] COMDLG_FILTERSPEC[] specs);
            new void SetFileTypeIndex(uint i);
            new void GetFileTypeIndex(out uint i);
            new void Advise(IntPtr events, out uint cookie);
            new void Unadvise(uint cookie);
            new void SetOptions(uint fos);
            new void GetOptions(out uint fos);
            new void SetDefaultFolder(IShellItem si);
            new void SetFolder(IShellItem si);
            new void GetFolder(out IShellItem si);
            new void GetCurrentSelection(out IShellItem si);
            new void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
            new void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
            new void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
            new void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
            new void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
            new void GetResult(out IShellItem si);
            new void AddPlace(IShellItem si, int fdap);
            new void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string ext);
            new void Close(int hr);
            new void SetClientGuid(ref Guid guid);
            new void ClearClientData();
            new void SetFilter(IntPtr filter);
            void GetResults(out IShellItemArray items);
            void GetSelectedItems(out IShellItemArray items);
        }

        [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellItem
        {
            void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
            void GetParent(out IShellItem si);
            void GetDisplayName(uint sigdn, out IntPtr name);
            void GetAttributes(uint mask, out uint attribs);
            void Compare(IShellItem si, uint hint, out int order);
        }

        [ComImport, Guid("b63ea76d-1f85-456f-a19c-48159efa858b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellItemArray
        {
            void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
            void GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);
            void GetPropertyDescriptionList(IntPtr keyType, ref Guid riid, out IntPtr ppv);
            void GetAttributes(int flags, uint mask, out uint attribs);
            void GetCount(out uint n);
            void GetItemAt(uint i, out IShellItem si);
            void EnumItems(out IntPtr e);
        }
    }
}

# LocalNote for Linux

LocalNote for 64-bit Linux desktops: one program file, `out/LocalNote`, with the .NET runtime inside.
It shows the same page as the Windows and Android apps in a GTK window (WebKitGTK), uses the same encryption
(AES-256-GCM, Argon2id, 10-digit PIN) and the same `.pnt` transfer file, so notes move between all three.

> **Status 0.1.0: built and core-tested, not yet run on Linux.** The vault, crypto, transfer and importer pass their
> self-checks (run on Windows against the Android code). The window itself (GTK/WebKitGTK) hasn't been started on a Linux
> desktop yet. Please report what happens the first time you run it.

## Install and run

Needs GTK 3 and WebKitGTK (most desktops already have them):

| Distro | Packages |
|---|---|
| Ubuntu 22.04+ / Debian 12+ | `sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0` |
| Fedora | `sudo dnf install gtk3 webkit2gtk4.1` |
| Arch | `sudo pacman -S gtk3 webkit2gtk-4.1` |

```sh
chmod +x LocalNote
./LocalNote                 # or: ./LocalNote notes.docx  to import files
```

Notes live in `~/.local/share/LocalNote/data` (folders 0700, files 0600). A second launch hands its files to the open window.

## Build (on Windows)

```powershell
.\build.ps1          # downloads the .NET 10 SDK (checked against Microsoft's SHA-512), publishes out\LocalNote
.\build.ps1 -Test    # also runs test\run-tests.ps1: needs a JDK, checks against the Android code in ..\Android
```

The build is deterministic: the same source gives the same SHA-256.

## What protects what, compared with Windows

| | Windows | Linux 0.1 |
|---|---|---|
| Notes on disk | AES-256-GCM, key from PIN (Argon2id 64 MiB) **and** the TPM | AES-256-GCM, key from PIN only, Argon2id 512 MiB, t=4 ("Reduced protection" on the lock screen) |
| Guessing the PIN from a copy of the files | Has to go through this PC's TPM, which locks out | Possible offline, about a second per guess per CPU core (10¹⁰ PINs) |
| Other programs reading the app's memory | Process DACL shield + watchdog | Non-dumpable process (`PR_SET_DUMPABLE 0`): other programs of yours can't ptrace it or read `/proc/<pid>/mem`; root can. WebKit's own processes aren't covered |
| Screenshots, screen recording | Window excluded from capture | Nothing on X11. Wayland already keeps other apps out of this window |
| Keyloggers | Keys taken off the keyboard first | Nothing on X11 (any X client can read keys). Wayland keeps them out |
| Accessibility readers (UI Automation / AT-SPI) | Page hidden from UI Automation | Accessibility bridge off (`NO_AT_BRIDGE=1`) and the page hidden with aria-hidden |
| Code injected through environment variables | WEBVIEW2_* cleared | Starts again without `LD_*`, GTK/GIO/GStreamer module paths, `WEBKIT_*` (remote inspector), `DOTNET_*` (startup hooks, diagnostics socket) |
| Cache, history, storage on disk | WebView2 InPrivate | Ephemeral WebKit context |
| Locks when | Minimised, 1 min in the background, idle, Windows locked, sleep | The same: minimised, 1 min in the background, idle (input in the window), screen locked or screensaver (GNOME, KDE, Cinnamon, MATE via D-Bus), sleep (logind) |
| After locking | Restarts itself so the PIN and text leave memory | The same |
| Copied text | Out of clipboard history, cleared after a minute | Cleared after a minute or on lock, if still there (clipboard managers may still keep a copy) |
| Copy/export needs a real person | Physical input within 10 s | Not checked |
| Moving/deleting the app needs the PIN | ACLs + Explorer hook | No: it's an ordinary file. Settings › Delete app erases everything and deletes the program |
| Phone transfer over USB | Windows Shell (MTP) | GVfs MTP mount (GNOME and other GVfs desktops); elsewhere copy the `.pnt` file by hand |

Advice: use full-disk encryption (LUKS, chosen when installing) and a Wayland session.

## Changes

- **0.1.0, 20 December 2026** First Linux version: the Windows app's vault, transfer, importer and exporter on .NET 10,
  in a GTK 3 + WebKitGTK window. PIN-only (no TPM yet). Untested on a Linux desktop.

## License

MIT, see [LICENSE](../LICENSE).

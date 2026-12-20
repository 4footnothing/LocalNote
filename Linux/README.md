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
| Keyloggers | Keys taken off the keyboard first | Nothing on X11 (any X client can read keys); Wayland keeps them out. Input methods (IBus, Fcitx), which receive every keystroke, are turned off: GTK's own input only, so no Chinese/Japanese/Korean input methods |
| Accessibility readers (UI Automation / AT-SPI) | Page hidden from UI Automation | Accessibility bridge off (`NO_AT_BRIDGE=1`) and the page hidden with aria-hidden |
| Code injected through environment variables | WEBVIEW2_* cleared | Starts again with only an allow-list of variables (home, path, display, `XDG_*`, locale, D-Bus); GStreamer plugins only from the system folders (not `~/.local/share/gstreamer-1.0`), no implicit Vulkan layers, no .NET diagnostics socket |
| Crash dumps | Excluded from Windows Error Reporting; WebView2's deleted | None: the app is non-dumpable and its core-dump limit (inherited by WebKit's processes) is 0 |
| Cache, history, storage on disk | WebView2 InPrivate | Ephemeral WebKit context |
| Locks when | Minimised, 1 min in the background, idle, Windows locked, sleep | The same: minimised, 1 min in the background, idle (input in the window), screen locked or screensaver (GNOME, KDE, Cinnamon, MATE via D-Bus), sleep (logind) |
| After locking | Restarts itself so the PIN and text leave memory | The same |
| Copied text | Out of clipboard history, cleared after a minute | Marked secret for clipboard managers (KDE's hint, honoured by Klipper and others), cleared after a minute or on lock if still there. Selected text (middle-click paste) is dropped on lock |
| Copy/export needs a real person | Physical input within 10 s | Not checked |
| Moving/deleting the app needs the PIN | ACLs + Explorer hook | No: it's an ordinary file. Settings › Delete app erases everything and deletes the program |
| Phone transfer over USB | Windows Shell (MTP) | GVfs MTP mount (GNOME and other GVfs desktops); elsewhere copy the `.pnt` file by hand |

Advice: use full-disk encryption (LUKS, chosen when installing) and a Wayland session. Settings › This computer shows the disk, swap, session type and whether programs may inspect each other (ptrace).
Same-user limits that remain: the program file is an ordinary file a program running as you could replace, and per-user config files some libraries read (for example `~/.asoundrc`) are outside the app's control.

## Changes

- **0.6.0, 21 December 2026** Backup reminder: after unlocking, a reminder with a *Back up* button once the last backup is older than a month (or a week, or never: Settings › Backup reminder), at most every 3 days. Settings shows when the last backup was. Kept inside the encrypted notes; nothing runs while LocalNote is locked or closed.
- **0.5.0, 20 December 2026** **Back up everything** (Settings): one encrypted file with the pages, folders, images, videos, sounds and the activity log, saved with a copy of the app to a folder you choose. It uses the heavy Argon2id (512 MiB, t=4) and an optional backup code; the file is read back and checked before it is offered, and the saved copy is compared with it. Restore it with *Restore from another device* on a computer without notes; restoring keeps the backup file. Videos and sounds travel in a new record kind that older readers skip (clips up to 128 MiB). Transfer files are now read back and checked before they are offered too. Windows 0.12.0 restores the same backups.
- **0.4.0, 20 December 2026** Changing your PIN now also gives the notes a new data key: pictures, videos, sounds, the activity log and the notes are re-encrypted under it, so an old copy of the vault file plus the old PIN no longer opens anything current. Crash-safe: the new copies are written beside the old ones, the vault file switches over in one step, and an interrupted change is completed or undone at the next unlock. Changing the PIN can take a moment with many pictures or clips.
- **0.3.0, 20 December 2026** A one-time transfer code, on by default: a random 16-character code (80 bits) shown once when the transfer file is made and asked for, with the PIN, when it is restored. A copy of a coded file can't be cracked by guessing PINs. Typing it is forgiving (case, spaces, dashes, O/0 and I/1). Older versions can't open coded files, so the option can be turned off. Files without a code use heavier Argon2id (128 MiB, t=4). Readable by Windows 0.10.0 and Android 1.7.0 and newer.
- **0.2.0, 20 December 2026** Clean start keeps only an allow-list of environment variables (0.1.0's block-list missed input-method,
  graphics-driver and character-set module paths), GTK's own input method, system-only GStreamer plugins, no core dumps from WebKit.
  Weak new PINs refused, "Suggest a random PIN", emergency erase PIN works during a wrong-PIN wait. Clipboard marked secret for
  clipboard managers; selected text dropped on lock. Session type and ptrace status in Settings. Still untested on a Linux desktop.
- **0.1.0, 20 December 2026** First Linux version: the Windows app's vault, transfer, importer and exporter on .NET 10,
  in a GTK 3 + WebKitGTK window. PIN-only (no TPM yet). Untested on a Linux desktop.

## License

MIT, see [LICENSE](../LICENSE).

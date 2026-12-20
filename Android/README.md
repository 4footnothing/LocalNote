# LocalNote for Android

The original LocalNote app (called "Private Notes" up to 1.3). Android 8 or later, no internet permission.
Notes are encrypted with AES-256-GCM under a key from a 10-digit PIN (Argon2id) and the Android Keystore.

## Build

```powershell
.\build.ps1   # → out\LocalNote.apk, signed with keys\release.p12
```

Needs JDK 17+ on PATH. No Gradle or Android Studio: the first run downloads the Android 14 platform jar, aapt2, d8 and apksig
from Google into `tools\` and refuses any file that doesn't match its pinned SHA-256.

`keys\` holds the signing key and its password and is **not in git**. Keep a backup of it somewhere safe: an APK signed with a
different key can't update the installed app, so losing it means uninstalling (and losing the notes on that phone).

The package id stays `app.privatenotes` so 1.4.0 installs over 1.3 and keeps its notes.

## Tests

`test\jvm` has JVM tests that load the app classes by reflection (run them with `build\classes`, `tools\android.jar` and the
`test\jvm\org\json` stand-ins on the classpath). The `test\*.py` UI tests need Python and Playwright.

## Changes

- **1.9.0** **Back up everything** (Settings): one encrypted file with the pages, folders, images and the activity log, saved with the app installer to a folder you choose (SD card, USB stick, Download). Argon2id 128 MiB with t=8 (twice a transfer file) and an optional backup code; the file is read back and checked before it is offered, and the saved copy is compared with it. Restore it with *Restore from another phone*, or on Windows 0.12.0 / Linux 0.5.0 and newer; restoring keeps the backup file. Desktop backups restore here without their videos and sounds (skipped unread, any size); one made with the desktops' 512 MiB setting is refused with a clear message when the phone hasn't the memory for it. Transfer files are now read back and checked before they are offered too.
- **1.8.0** Changing your PIN now also gives the notes a new data key: pictures, videos, sounds, the activity log and the notes are re-encrypted under it, so an old copy of the vault file plus the old PIN no longer opens anything current. Crash-safe: the new copies are written beside the old ones, the vault file switches over in one step, and an interrupted change is completed or undone at the next unlock. Changing the PIN can take a moment with many pictures or clips.
- **1.7.0** A one-time transfer code, on by default: a random 16-character code (80 bits) shown once when the transfer file is made and asked for, with the PIN, when it is restored. A copy of a coded file can't be cracked by guessing PINs. Typing it is forgiving (case, spaces, dashes, O/0 and I/1). Older versions can't open coded files, so the option can be turned off. Files without a code use heavier Argon2id (128 MiB, t=4). Readable by Windows 0.10.0 and Linux 0.3.0 and newer.
- **1.6.0** Emergency erase PIN, as on the desktop (Settings › Emergency erase PIN, off by default): a second PIN that erases
  every page, image, the log and the settings when entered on the lock screen, even during a wrong-PIN wait, and leaves the app
  looking freshly installed. It must be at least 3 digits different from your PIN; changing the PIN turns it off. Erasing now
  deletes the Keystore key first.
- **1.5.0** Hidden from accessibility services, autofill, the assistant and content capture; taps ignored while another app
  draws over it. Copied text marked sensitive (out of keyboard clipboard history) and cleared after a minute or when the app is
  left. The activity log is now encrypted with the notes' key (needs the PIN) and goes with "Erase all notes"; events while locked
  wait in a small pending file. No silent fallback to PIN-only if the Keystore fails. The grace period for pickers and USB
  settings is 60 s instead of 3 min. Weak new PINs refused, "Suggest a random PIN". Reminder to delete a saved transfer file.
- **1.4.0** Renamed to LocalNote (name on the phone, screens, the install file sent to another phone). Builds on Windows with `build.ps1`.
  Kept on purpose for compatibility: the `Private Notes transfer ….pnt` file name, which other devices look for, and the
  Word export's author field.
- **1.3** 10-digit PINs, Argon2id, transfer to another phone over USB.

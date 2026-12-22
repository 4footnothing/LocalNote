# LocalNote for Windows

The Android LocalNote app, rebuilt for Windows 10/11 as one file: `out\LocalNote.exe`.
It uses the same page, the same encryption (AES-256-GCM, Argon2id t=3 / 64 MiB / 4 lanes, 10-digit PIN) and the same `.pnt` transfer file, so notes move both ways between the phone and the PC.

## Build

```powershell
.\build.ps1          # downloads the C# compiler + WebView2 SDK from nuget.org on first run (checked against pinned SHA-512s)
.\build.ps1 -E2E     # test-only build in out\e2e\: page readable by UI Automation, never use it for real notes
.\update.ps1 -Sha256 <hash>   # puts out\LocalNote.exe in place of your installed copy, keeping its protection (close LocalNote first)
```

UI tests drive the test build with `test\ui.ps1` (`Install-App`, `Enter-Pin`, `Click`, `Remove-App`). The normal build hides its page from UI Automation, so it can't be scripted.

```powershell
.\test\run-tests.ps1   # needs a JDK: builds the Java interop harness from ..\Android and uses its test\samples
```

The tests check Argon2 against RFC 9106 and the Android Java code, `.pnt` files both ways
against the Android `Transfer.java`, the importer/exporter against the Android versions, the TPM vault and activity log, and the file protection.
Set `PN_TEST_WRONG_PIN=1` to also test a wrong PIN. Each wrong PIN counts against Windows' TPM anti-guessing limit, so it's off by default.
See [SECURITY.md](SECURITY.md) for the security audit and how to test the defences by hand.

## Using it

Put `LocalNote.exe` anywhere. On first start it moves itself into a `LocalNote` folder there,
because the folder is what gets protected. Notes live in `%LOCALAPPDATA%\LocalNote\data`.

| Want to… | How |
|---|---|
| Move the app | Settings › Move app (PIN). Moving it in Explorer also asks for the PIN. |
| Delete the app | Settings › Delete app (are-you-sure, then PIN). Deleting the folder in Explorer also asks. |
| Phone → PC | Phone: Settings › Transfer › save files. PC: *Restore from another device* › *Find it on a connected phone* (USB, File transfer) or choose the `.pnt`. |
| PC → phone | Settings › Transfer to another device › *Copy to the phone* (puts the `.pnt` in Download). On the phone: *Restore from another phone*. |
| PC → PC | Same screen › *Save the transfer files to a folder*. This writes the exe and the `.pnt` together. |
| Backup | Settings › *Back up everything* › *Save the backup to a folder*: the exe and `LocalNote backup ….pnt`, including videos and sounds. Restore like a PC → PC transfer; the backup file is kept. |
| Add a video or sound | In a page: *Blocks* (or type /) › *Video or sound*. MP4, MOV, M4V, M4A, MP3 or WAV, up to 100 MB. Click its frame to resize or delete it. |

A copy of the exe never carries notes. Opening a copy says so.

## What protects what

- **Notes on disk.** The key is encrypted with your PIN (Argon2id) and then by a TPM key that only opens with a value derived from your PIN. Admin rights don't open it, copying the files to another PC doesn't open it, and the TPM's anti-guessing limit slows PIN guessing.
- **Screen capture, sharing, streaming, remote viewers.** The window is excluded from capture (`WDA_EXCLUDEFROMCAPTURE`) and shows as nothing. If Windows can't do that, the app won't open.
- **Keyloggers.** While the window is in front, typed characters are taken off the keyboard with a low-level hook and handed to the app directly, so other programs' hooks, raw input and key polling don't get them. The PIN pad also shuffles after every digit. Keys 1–0 pick button *positions*, so even a logger that does see keys only learns positions.
- **Programs reading the window's text.** The page is hidden from UI Automation, locked or unlocked: the PIN pad layout, the note list, the note you're typing in and, since 0.8.0, the title and search boxes while you type in them (F33). Screenshots are blocked regardless.
- **Clipboard.** Text you copy or cut in the app is kept out of clipboard history (Win+V), the cloud clipboard and clipboard managers that honour Windows' privacy flag. It's cleared after a minute, or when the app locks, unless you've copied something else since.
- **Walking away.** The app locks after 5 minutes without keyboard or mouse input (Settings › Lock when idle: 1 to 15 minutes), after about a minute behind another program's window, when the screen saver starts, and also when it's minimised or closed, when Windows locks, on a user switch or Remote Desktop disconnect, and when the PC sleeps or hibernates. Win+L locks Windows and the app together. Windows' *Dynamic Lock* (Settings › Accounts › Sign-in options) locks both when your paired phone goes out of range.
- **Someone forcing you to open it.** Settings › Emergency erase PIN (off by default): a second PIN that erases everything when entered on the lock screen and leaves the app looking freshly installed. It doesn't stop someone who copied the disk beforehand.
- **Files outside the app.** Export and import file names (which are note titles) aren't recorded in Recent Items or the file dialogs' history. The data folder is excluded from Windows Search. Settings › This PC shows whether BitLocker, page-file encryption and hibernation leave note text readable on the disk.
- **Noticing a stolen PIN.** After each unlock, the app shows when it was last opened and how many wrong PINs were entered since.
- **Code injected into the app.** Only Microsoft-signed DLLs can load into it, and Windows' legacy injection points (global hook DLLs, AppInit_DLLs) are switched off for it. Third-party Explorer add-ons don't show in its file dialogs as a result.
- **Memory while unlocked.** The app and the WebView2 processes holding your notes refuse to be read, dumped, debugged or injected into by other programs, including ones running as you. Administrators are the exception (see Limits).
- **Photos, videos and sounds.** Location, date, camera model and other metadata are removed when you add them, and file names aren't kept (F32). Clips play from memory; nothing decrypted is written to disk.
- **Watchdog.** If another program gets access to the app's memory (an administrator's tool, or a program that started LocalNote itself), the app locks at once, warns you which program it is, and refuses your PIN until that access is gone. A program that only launched it is shaken off automatically: the app restarts itself.
- **Fake keystrokes and clicks.** Copying and exporting need real keyboard or mouse input in the app within the last 10 seconds, and only real input counts toward the idle lock. A program sending input can't copy notes out or keep the app open.
- **Memory after locking.** When the app locks after being unlocked, it restarts itself (the window comes back locked, in the same place), so the PIN and note text aren't left in memory for a program that reads it later.
- **Launch settings.** WebView2 settings that other programs can plant in your environment (a remote-debugging port, another browser folder) are ignored.
- **Crash reports.** The app is excluded from Windows Error Reporting, and WebView2 crash data is never sent to Microsoft and is deleted at start, so a crash dump can't carry the unlocked key or note text off the PC.
- **Move / delete.** Folder permissions deny deleting or moving the app and its data, and adding files next to the exe (so no DLL can be planted there). An Explorer add-in asks "are you sure?" and for the PIN. A moved app asks for the PIN before it opens the notes.

## Limits (honest)

- An attacker with **admin rights** can't read your notes, but can still **delete** them or change folder permissions. Nothing in user space can stop an admin from destroying files.
- **Administrators and the kernel.** An administrator (or malware that gets admin) can read the unlocked app's memory, because Windows lets admins bypass process permissions. The watchdog notices most such tools and locks the app, but a quick read between its checks, a system service or a driver can slip past. Kernel-level keyloggers and screen grabbers are out of reach for any normal app too. While the app is locked, nothing secret is left in its memory. Your account is safest as a **standard (non-admin) account**: then malware can't get admin without your password.
- **Fake PIN pads.** Malware running as you can show a lookalike LocalNote window, or swap the exe, and ask for your PIN. No app can prevent that. Be wary if LocalNote asks for your PIN when you didn't open it.
- `move` in a command prompt within the same drive skips the Explorer add-in. The app then sees it was moved and asks for the PIN before opening.
- Videos and sounds stay on this PC when you transfer to a phone (the phone app shows pictures only), and Word, text and PDF exports show them as [Video] or [Sound]. Videos the PC can't decode (for example HEVC from newer iPhones without Windows' HEVC extension) are kept but say they can't be played.
- Windows' file dialogs (choose files, save export) aren't hidden from capture. They show file names, not notes.
- Wrong PINs count toward the TPM anti-guessing limit that **Windows Hello PIN sign-in shares**. After several wrong PINs, both pause for a while.
- On a PC **without a TPM**, only the PIN layer protects the notes (the lock screen and Settings say so). Someone with a copy of the files can then guess offline. Since 0.8.0 each guess costs 512 MiB of memory and about a second (Argon2id t=4), 8 times the memory and about 10 times the time of before, which raises the cost of trying all 10 billion PINs but doesn't put it out of reach of a determined attacker. BitLocker is the real fix there: without the drive key, there are no files to copy.
- A **transfer file** (`.pnt`) is protected only by your 10-digit PIN (Argon2id 64 MiB, the Android app's setting), with no TPM. Anyone who gets a copy can try PINs offline, and the PIN they find also opens the vault on this PC. Keep transfer files on you and delete them once used (the app deletes them after a restore and when it locks).
- **Exports** (Word, text, PDF) aren't encrypted: that's what makes them open in other apps. Windows may also make a thumbnail of a PDF or Word file when you browse to it in Explorer.
- Clipboard managers that ignore Windows' privacy flag can still read what you copy while it's on the clipboard. Copying from the app gives plain text (no formatting), the same as pasting into it.
- The app's own wrong-PIN wait time is stored unencrypted, so malware running as you could reset it. The TPM's anti-guessing limit can't be reset that way.

## Changes

Versions are **a.b.c**: a = main version (0 while LocalNote is in beta), b = update (new features, new encryption and the like), c = bug fix. Each version is a git tag (`windows-a.b.c` since 0.8.1) and a GitHub release.

**0.13.2, 22 December 2026**
- No Windows crash dump of the app is written any more (it could have held note text in memory); the earlier "exclude from Error Reporting" step didn't stop dumps on PCs with machine-wide crash dumps turned on (F6).
- The notes file is padded so its size no longer reveals roughly how much text a note holds (F8).
- If another program plants a .NET "profiler" to run code inside LocalNote at startup, LocalNote now restarts itself clean and the planted code never reaches your notes (F44).
- The audit is corrected: a program running as you can load code into the WebView2 browser process through a Windows hook; the decrypted notes live in a separate, locked-down process where that same code can't load, and no note read was achieved, but this is now documented honestly rather than marked fixed (F24).

**0.13.1, 22 December 2026**
- Fixed: a program that opened LocalNote's browser folder before LocalNote started could see its page. LocalNote now insists on having that folder to itself, and doesn't open otherwise (F43).
- The watchdog also notices injected code by where its thread starts, even when the program that injected it has already let go (F42).
- New automated test of hostile notes against the page's sanitizer.

**0.13.0, 21 December 2026**
- Backup reminder: after unlocking, a reminder with a *Back up* button once the last backup is older than a month (or a week, or never: Settings › Backup reminder), at most every 3 days. Settings shows when the last backup was. Kept inside the encrypted notes; nothing runs while LocalNote is locked or closed.

**0.12.0, 20 December 2026**
- **Back up everything** (Settings): one encrypted file with the pages, folders, images, videos, sounds and the activity log, saved with a copy of the app to a folder you choose. It uses the heavy Argon2id (512 MiB, t=4) and an optional backup code; the file is read back and checked before it is offered, and the saved copy is compared with it. Restore it with *Restore from another device* on a PC without notes; restoring keeps the backup file. Videos and sounds travel in a new record kind that older readers skip (clips up to 128 MiB). Transfer files are now read back and checked before they are offered too. Linux 0.5.0 restores the same backups.

**0.11.0, 20 December 2026**
- Changing your PIN now also gives the notes a new data key: pictures, videos, sounds, the activity log and the notes are re-encrypted under it, so an old copy of the vault file plus the old PIN no longer opens anything current. Crash-safe: the new copies are written beside the old ones, the vault file switches over in one step, and an interrupted change is completed or undone at the next unlock. Changing the PIN can take a moment with many pictures or clips.

**0.10.0, 20 December 2026**
- A one-time transfer code, on by default: a random 16-character code (80 bits) shown once when the transfer file is made and asked for, with the PIN, when it is restored. A copy of a coded file can't be cracked by guessing PINs. Typing it is forgiving (case, spaces, dashes, O/0 and I/1). Older versions can't open coded files, so the option can be turned off. Files without a code use heavier Argon2id (128 MiB, t=4). Readable by Linux 0.3.0 and Android 1.7.0 and newer.

**0.9.0, 20 December 2026** (from three outside reviews; F40–F41 in SECURITY.md)
- The app's threads are shielded like its processes (F40): before, any program running as you could suspend a thread of the app or of WebView2 and change its registers, enough to run code inside the shielded app. The watchdog also watches thread handles now.
- The PIN check for Explorer's move/delete prompt runs in a fresh copy that no other program holds a handle to (F41): before, any program could open that genuine PIN prompt while able to read its memory.
- New PINs that are easy to guess (repeats, sequences, 3 or fewer different digits) are refused; "Suggest a random PIN" on the screens that ask for one.
- The emergency erase PIN works even during a wrong-PIN wait. Erasing deletes the TPM key first. WebView2 crash data is deleted when the app closes too.
- Settings › This PC also shows the account type (standard or administrator), the UAC level and Secure Boot.
- After restoring from a phone, a reminder that the transfer file is still on the phone. `update.ps1` updates an installed copy and keeps its protection.

**0.8.1, 20 December 2026**
- The phone app is now called LocalNote too: the transfer screens say so. The transfer file name is unchanged, so Private Notes 1.3 phones still work.
- Source moved into the `Windows/` folder of the repo, beside the Android and Linux versions.

**0.8.0, 19 December 2026** (hardening against the threat model's remaining limits; F33–F39 in SECURITY.md)
- Emergency erase PIN (optional), "last opened" notice after each unlock, idle lock from 1 to 15 minutes, lock when the screen saver starts.
- Title and search boxes hidden from UI Automation while you type (F33). Export and import file names no longer go into Recent Items or the dialog history (F34).
- The data key is kept encrypted in memory and opened only for each operation; more Windows protections against code injection (F35).
- PCs without a TPM: a visible notice on the lock screen, and much heavier PIN stretching, applied to older vaults at their next unlock after a checked backup (F36).
- Settings › This PC shows BitLocker, page-file encryption and hibernation status. The data folder is excluded from Windows Search. The build prints the exe's SHA-256, published with each release.
- A new vault starts with a plain "About LocalNote" page listing what the app does (replacing the Welcome checklist).

**0.7.0, 18 December 2026**
- Videos and sounds in notes (MP4, MOV, M4V, M4A, MP3, WAV), encrypted like pictures and stripped of location, dates and device details (F32). Photos were already stripped; that's now tested.
- Windows Hello as a second factor (0.6.0) is withdrawn. If you turned it on in 0.6.0, turn it off there before updating; this version says so and changes nothing.

**0.6.0, 18 December 2026** (withdrawn in 0.7.0)
- Windows Hello as an optional second factor after the PIN, with a recovery code.

**0.5.0, 18 December 2026**
- Watchdog (F29): an administrator's tool or a launching program with access to the app's memory makes it lock, warn you and pause PIN entry. Before, they could read the unlocked app unseen.
- Touch screens and pens count as real input for copy and export (F30).

**0.4.0, 18 December 2026**
- Other programs, even ones running as you, can no longer read the memory of the unlocked app or its WebView2 processes (F26). Before, a plain memory scanner read the open note.
- Fake keystrokes and clicks can't copy or export notes, or keep the app from idle-locking (F27). Before, injected Ctrl+A, Ctrl+C copied a note to the clipboard.

**0.3.0, 18 December 2026** (security review: code review, fuzzing and live attacks; F18–F25 in SECURITY.md)
- The app restarts itself when it locks after an unlock, so the PIN and notes don't stay in memory. Before, the PIN was still in memory 15 seconds after locking.
- WebView2 settings from environment variables are ignored. Before, a program running as you could set one that opened the unlocked page to remote debugging.
- A crafted Word file could crash the app, and a zip with a very long file name could freeze it. Both are refused now.
- WebView2 crash data is never sent to Microsoft, and leftover crash dumps are deleted.

**0.2.3, 18 December 2026**
- The exe's version number follows this scheme (it said 1.3.0.0, carried over from the Android app).

**0.2.2, 18 December 2026**
- UI Automation: the note list, and the note you're typing in, are now hidden from other programs too (F17 in SECURITY.md). Only a title or search box with focus still shows its text.

**0.1.0 – 0.2.1, 17 December 2026**
- Activity log: its TPM key was shared by every LocalNote vault on the PC, and creating a key replaces one with the same name. A second vault (the test suite was enough) left the app unable to read its log, and it silently stopped logging. Each data folder now has its own log key, and a log whose key is gone starts again.
- Settings › Change PIN said "6-digit"; PINs are 10 digits.
- Security audit (see [SECURITY.md](SECURITY.md)): page hidden from UI Automation, private clipboard, 5-minute idle lock, no crash reports, no files can be added to the app folder.
- Locks after about a minute in the background; only Microsoft-signed DLLs load into the app; the build checks the SHA-512 of the compiler and WebView2 packages it downloads.
- Activity log is now encrypted with your PIN. A red-team test found the log could be read without the PIN (it leaked the PC name and your unlock/wrong-PIN history, though never note content). The history now needs the PIN; only wrong-PIN attempts made while locked sit in a small file readable without it, and they fold into the main log when you next unlock.
- `build.ps1 -E2E` makes a test-only build for UI tests (`test\ui.ps1`).
- WebP/HEIC images aren't decoded on Windows. The app can't build or install the Android APK; the phone needs LocalNote (or Private Notes 1.3) already installed.

## License

MIT — free to use, modify and distribute. See [LICENSE](LICENSE).

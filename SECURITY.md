# Security audit: LocalNote for Windows

Audit and hardening done 17 December 2026 against the brief in `prompt.txt`. Everything marked *verified* was tested on a real Windows 10 PC (standard user, TPM 2.0).

## 1. Summary and the honest boundary

The notes are well protected **at rest**. The data key is random. It's encrypted with a key derived from the PIN (Argon2id) and then by a TPM key that only opens with a value derived from the same PIN. No key is stored in plain form, and nothing uses DPAPI or Credential Manager. Copying the files to another PC, or reading them as an administrator, gets ciphertext. Guessing the PIN has to go through this PC's TPM, which rate-limits and locks out.

**While the app is unlocked**, it protects the screen, the keyboard, the clipboard and the window's text from ordinary programs running as you. It can't protect its own memory. The notes are decrypted inside the WebView2 renderer process (`msedgewebview2.exe`), and any program running as you, or as an administrator, can read that process's memory. No user-mode app can stop that. The same goes for kernel drivers, a camera pointed at the screen, and malware that injects code into the app.

| Attacker | Locked | Unlocked |
|---|---|---|
| Thief with the disk, or a copy of the files | Safe (needs this PC's TPM + PIN) | n/a |
| Another Windows user (not admin) | Safe (no access to your profile) | Safe |
| Program running as you: screenshots, recording, sharing | Safe | Safe (window excluded from capture) |
| Program running as you: keylogger (hook, raw input, polling) | Safe | Safe (keys taken off the keyboard first) |
| Program running as you: reads window text (UI Automation, AI desktop agents) | Safe | Safe, except a note title while its title box has focus (see F17) |
| Program running as you: clipboard history / sync | n/a | Safe for monitors that honour the flag (**fixed today**) |
| Program running as you: reads process memory | Safe (key wiped on lock) | **Exposed** |
| Administrator / SYSTEM | Can't read; **can delete** | **Exposed** (memory, kernel) |

## 2. Findings

| ID | Vector | Severity | Location | Attack | Status |
|---|---|---|---|---|---|
| F1 | UI Automation exposes note text and the PIN pad layout | Medium | `src/MainForm.cs` `Shim()` | Any program running as you (including an AI agent driving the desktop) walks the window's UIA tree and reads open notes. Combined with a mouse hook, the pad layout gives away the PIN. Verified: the audit read note text this way before the fix. | **Fixed — see F17.** Everything except the focused element's ancestors is set `aria-hidden`, re-applied on every DOM and focus change. |
| F2 | Copied note text goes to clipboard history, the cloud clipboard and clipboard managers, and stays on the clipboard | Medium | `src/MainForm.cs:149`, `web/index.html` copy/cut handler | Text you copied once is kept in Win+V history, synced if Cloud Clipboard is on, and readable by any program until you copy something else. | **Fixed.** Copy and cut go through the app. The entry is marked `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0` and `CanUploadToCloudClipboard=0`. It's cleared after 60 s or on lock, unless something else was copied since. Verified. |
| F3 | No idle lock | Medium | `src/MainForm.cs:62` | Walk away without locking Windows and the notes stay open indefinitely. | **Fixed.** Locks after 5 minutes without keyboard or mouse input (`GetLastInputInfo`). |
| F4 | Activity log TPM key had one fixed name for every vault | Medium | `src/Vault.cs:49` | `Tpm.Create` overwrites by name, so any second vault on the PC replaced the log key. The app then silently stopped logging (loss of the audit trail). Happened for real when the test suite ran. | **Fixed.** Each data folder gets its own key name, and an unreadable log starts again. Two tests cover this. |
| F5 | DLL planting next to the exe | Low | `src/AppGuard.cs:98` | `mscoree.dll` isn't a KnownDLL. A copy dropped in the app folder loads into the app at start, before the keyboard shield, and sees the PIN. | **Fixed twice over.** The app folder also denies creating files and folders (test added), and since F14 an unsigned DLL wouldn't load anyway. |
| F6 | Crash dumps | Low | `src/AppGuard.cs:267` | A Windows Error Reporting dump of an unlocked app can hold the key or note text. | **Fixed.** The app is excluded from WER while installed. WebView2 already runs with `--disable-breakpad`. |
| F7 | App-level wrong-PIN wait time stored unencrypted | Low | `src/Vault.cs:642` (`prefs.json`) | Malware running as you can reset the app's 30 s to 15 min wait. | Accepted. The TPM's anti-guessing lockout is the real limit, and it can't be reset by a user. |
| F8 | Metadata on disk | Low | `%LOCALAPPDATA%\LocalNote\data` | `vault.bin` size gives a rough amount of text, and the `images\` file count and sizes are visible. Titles, bodies, tags and the log are encrypted. | Accepted. |
| F9 | `bin\` (WebView2 loader, Explorer add-in) in a folder you can write to | Low | `src/Program.cs:102`, `src/AppGuard.cs:276` | Both files are rewritten from copies inside the exe at every start. A program running as you could swap them in the brief gap. | Accepted (anything running as you has easier routes). |
| F10 | PCs without a TPM | Info | `src/Vault.cs:678` | Only the PIN layer then protects the key, so a copy of the files can be guessed offline (Argon2id t=3, 64 MiB; 10¹⁰ PINs). | By design and shown in Settings. Documented in the README. |
| F11 | Decrypted notes in memory | Info | WebView2 renderer, .NET strings | JavaScript and .NET strings can't be wiped. The data key (`byte[]`) is wiped on lock (`src/Vault.cs` `LockNow`). | Inherent, documented. |
| F12 | Context menu and dropdown popups are drawn by WebView2's own process | Info | `src/MainForm.cs` context menu filter | They're not covered by the window's capture exclusion (not verified). The menu only offers cut/copy/paste and spelling suggestions, which can echo a misspelt word. | Accepted. |
| F13 | Build downloads not checked | Medium | `build.ps1` | The C# compiler and WebView2 kit were fetched from nuget.org by version only. A tampered package would quietly end up in every build (supply chain). | **Fixed.** Each package's SHA-512 is pinned (equal to the hash nuget.org publishes). A mismatch deletes the download and stops the build. Verified both ways. |
| F14 | Code injected into the app process | Medium | `src/AppGuard.cs` `HardenProcess`, called first in `Main` | Malware running as you loads a DLL into the app (LoadLibrary injection, global hook DLLs, AppInit_DLLs) and reads the PIN and notes from inside, before the keyboard shield. | **Fixed for the app's own process.** Process mitigation policies: Microsoft-signed DLLs only, and legacy extension points disabled. Test: an unsigned DLL is refused (error 577) while Windows' DLLs load. Verified on the running app with `Get-ProcessMitigation`. Doesn't stop direct memory reads, or the WebView2 processes being targeted. |
| F15 | Notes stay decrypted while the app sits behind other windows | Low | `src/MainForm.cs` idle timer | Switch to another window without minimising and the notes stay decrypted in memory indefinitely, a long window for memory-reading malware. | **Fixed.** Locks after about 60–70 s while another program's window is in front (the app's own dialogs don't count). Verified: locked 65 s after Alt+Tab; still open after 75 s with its own save dialog in front. |
| F16 | Activity log readable without the PIN | Low | `src/Vault.cs` log section | Found in the red-team exercise: the log's TPM key had null auth, so any program running as you decrypted the full log (PC name, OS, unlock/wrong-PIN history with timestamps, device names from restores) without the PIN. Metadata, not note content. | **Fixed.** The log is now encrypted with the data key (needs the PIN; it's only ever shown while unlocked). Only locked-time events (a wrong PIN) go to a small pending file under the no-PIN key, and fold into the main log on the next unlock. The red-team attack now recovers only locked-time events, never the history. Verified by test (the attack is replayed in `Tests.cs`). |
| F17 | **UI Automation leaks note content while unlocked** | **High** | `src/MainForm.cs` `Shim()` (aria-hidden mitigation) | Second red-team: a plain UIA tree walk of the **unlocked** window returns note **titles and preview text** (and folder names) as `Text` elements — a real note was read this way, no memory access, no exploit. This is the exact threat the UIA-hiding was meant to stop (UI scrapers, AI desktop agents). Root cause: `aria-hidden` on an ancestor does **not** prune subtrees containing focusable content (buttons/cards) from Chromium's accessibility tree, so the note list stays exposed. The earlier F1 "fixed" verification only tested the lock/setup screen, which hides, and missed this. | **Fixed 2026-12-18.** Two parts. (1) The `aria-hidden` pass is re-run by a `MutationObserver` on the **whole subtree** (it only watched `body`'s direct children before), so content rendered deep after unlock is hidden too. (2) Chromium ignores `aria-hidden` on any ancestor of the **focused** element, and measured with the editor focused, the whole editor screen (title, note text, toolbar) was readable. So the pass now leaves the focus path un-hidden and hides everything beside it at every level, including the focused element's own children (the editor's text blocks). It re-runs on focus changes and text edits too. `serialize()` strips the attribute so it never reaches stored notes or exports. Verified with a scratch build that left the PIN screen readable (hidden only 90–240 s after load): note list: 0 buttons, no title. Editor focused: 0 buttons, no note text, including text typed while hidden (it was in the note once hiding ended). **Residual:** a focused `<textarea>`/`<input>` exposes its own value, so the note **title** is readable while the title box has focus, and so is the search box. Earlier attempts that failed and were reverted: subclassing the WebView's child windows to swallow `WM_GETOBJECT` (the UIA provider lives in the browser process), and `--disable-renderer-accessibility` (WebView2 re-enables accessibility when a UIA client attaches). |

### Checked and found sound

- **Crypto:** AES-256-GCM with a fresh random 96-bit nonce on every write (`src/Vault.cs:727`, `:767`). The header is authenticated data, so tampering fails the tag check on read. There's no custom cipher, no ECB/CBC and no hard-coded key.
- **Keys and RNG:** Argon2id t=3 / 64 MiB / 4 lanes with a random 16-byte salt per vault, checked against RFC 9106 (`src/Vault.cs:718`). Random values come from `RNGCryptoServiceProvider`. The TPM key's authorisation value is derived from the PIN key.
- **Brute force:** 5 free attempts, then exponential backoff from 30 s to 15 min (`src/Vault.cs:53`), plus the TPM's hardware lockout. PINs are 10 digits (10¹⁰).
- **Lock triggers:** minimise, close, Windows lock, sleep, and now idle (5 min) and background (about 1 min). The key is dropped 4 s after hiding regardless of the page.
- **Page injection (XSS):** imported and stored HTML is rebuilt node by node from an allowlist inside an inert `<template>` (`web/index.html:1486`). The CSP is `default-src 'none'; img-src data:` (`web/index.html:6`). Every request except the page itself gets a 403, and navigation, new windows, downloads, external links, DevTools and host objects are blocked. The PDF view runs with script off.
- **Disk leaks:** the WebView runs InPrivate (`src/MainForm.cs:101`) with no cache or storage on disk. Transfer files are deleted on lock. Import parses in memory, so there's no path-traversal route. Exports are plain files written only where you choose, with a warning.
- **Screen capture:** `WDA_EXCLUDEFROMCAPTURE`, falling back to `WDA_MONITOR`. If neither works, the app won't open (`src/MainForm.cs:77`). The PDF helper window is excluded too. Verified that a DWM thumbnail (what Alt+Tab and taskbar previews use), registered by another program and then screenshotted, is solid black (a Notepad control showed full content).
- **Keyloggers:** a low-level hook takes printable keys while the window is in front and hands them to the page directly (`src/SecureInput.cs:56`). The PIN pad reshuffles after every digit. Verified with real typing: a hook, raw input and `GetAsyncKeyState` polling all caught text typed in Notepad and nothing typed in the app.
- **Network:** the app never goes online, and the WebView's background traffic is switched off.
- **LLM / AI:** the app has no AI features, prompts, embeddings or tools, so prompt injection and excessive agency don't apply. Against AI agents *acting on the desktop*: screenshot-based agents see nothing (capture exclusion), and UIA-based agents see an empty window (F1).

## 3. Not implemented from the brief, and why

- **A setting to turn capture protection off.** Turning it off would only weaken the app. If Windows can't exclude the window, the app falls back to `WDA_MONITOR`, and if that fails too it refuses to open rather than show notes.
- **Keystroke chaff (fake key events).** The brief allows out-of-band input handling instead, and the app already uses it: loggers receive nothing at all, which beats receiving noise. Injecting fake keys system-wide would trip antivirus and EDR tools and could type into other windows.
- **On-screen keyboard for notes.** Keyloggers already get nothing from typing in the app (verified). The PIN already uses a shuffling pad.
- **Hook detection banner.** Windows offers no reliable way for a standard user to list other programs' keyboard hooks, so a warning would be guesswork. The shield works whether or not a hook is present.
- **Anti-debugger checks.** A program running as you can read the app's memory without a debugger, and the notes sit in WebView2's process anyway. A debugger check would be theatre.

## 4. Testing it yourself

Run the automated suite first (`test\run-tests.ps1`, see the README). It covers the crypto, tampering rejection, the TPM vault, the activity log, wipe-on-erase and the file protection. Then check these by hand with a test install:

1. **Screenshots and recording:** with notes open, press PrintScreen, use Snipping Tool, and record with OBS (Display Capture and Window Capture). The window area is empty or black. Hover the taskbar button and press Alt+Tab: the preview is blank.
2. **Keylogger:** build `test\KeyloggerSim.cs` (`KeyloggerSim.exe logger 60`), type a word in Notepad and another in a note. The logger lists only the Notepad word. Synthetic keys (SendInput) pass through on purpose for the on-screen keyboard, so this test needs real typing.
3. **UI Automation:** open *Accessibility Insights* or *Inspect.exe* on the app window. At the **lock screen** you see only the window frame (PIN pad hidden). Unlock it: the note list is hidden too, and so is an open note while you type in it (F17). Only the title shows, while the title box has focus.
4. **Clipboard:** copy text in a note and press Win+V. It isn't in the history. Wait a minute: the clipboard is empty. Copy in the app, then copy something in another app: your later copy survives.
5. **Idle and background lock:** leave the PC untouched for 5 minutes, or Alt+Tab to another program for a minute. The app shows the PIN screen.
6. **DLL planting:** try to save any file into the app's `LocalNote` folder. Access is denied.
7. **Injection:** run `Get-ProcessMitigation -Id <app pid>` in PowerShell. `BinarySignature.MicrosoftSignedOnly` and `ExtensionPoint.DisableExtensionPoints` are both ON.
8. **Build downloads:** delete `tools\` and change one character of a pinned hash in `build.ps1`. The build refuses the download.

## 5. What remains (checklist)

- [ ] Memory of the unlocked app, readable by anything running as you or as admin (F11).
- [ ] Kernel drivers, firmware, hardware keyloggers, cameras.
- [ ] An administrator can delete the notes or change permissions (but can't read them while locked).
- [ ] PCs without a TPM: offline PIN guessing (F10).
- [ ] Screen readers can't read the app (F1, deliberate), and clipboard tools that ignore the privacy flag can still read copies (F2).
- [ ] Windows file dialogs and WebView2 popups aren't excluded from capture (F12). They show file names and menu items, not notes.

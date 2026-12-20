# LocalNote

Private, offline notes behind a 10-digit PIN. Everything is encrypted on the device (AES-256-GCM, key from Argon2id), and nothing is ever sent anywhere.
Notes move between devices in one encrypted `.pnt` transfer file that only opens with the same PIN.

| Folder | Platform | Builds | Version |
|---|---|---|---|
| [Windows/](Windows/) | Windows 10/11 | `Windows\build.ps1` → `Windows\out\LocalNote.exe` | 0.11.x |
| [Linux/](Linux/) | Linux x64 desktop (GTK + WebKitGTK) | `Linux\build.ps1` → `Linux/out/LocalNote` | 0.4.x |
| [Android/](Android/) | Android 8+ | `Android\build.ps1` → `Android\out\LocalNote.apk` | 1.8.x |

Each folder is a separate copy of the app with its own version number, so one platform can change without touching the others.
The `.pnt` transfer format is shared, so all three read each other's transfer files.

## Versions and commits

Versions are `a.b.c`: a = main version (0 while in beta, Android is already past 1), b = new features or encryption, c = bug fixes.

- Every commit starts with the version and platform it changes: `0.8.1 (Windows): fix the PIN pad focus`, `0.1.0 (Linux): first version`.
- Releases are tagged per platform: `windows-0.8.1`, `linux-0.1.0`, `android-1.4.0`. Tags from before the split (`0.1.0` … `0.8.0`) are Windows releases.

## License

MIT, see [LICENSE](LICENSE).

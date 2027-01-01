# VolatileFirst

**Volatile evidence first. Designed for a court-oriented collection record.**

VolatileFirst version 1 (v1) is a standalone, free, zero-install Windows x64 live-response collector from The Waldrep Company LLC ([thewaldrepcompany.com](https://thewaldrepcompany.com)). It is a Digital Forensics and Incident Response (DFIR) on-scene tool. It is not DFIR Toolkit. Real-Windows field validation is still pending, so this build is not presented as a completed courtroom release.

The product is a single static Windows x64 executable, `volatilefirst.exe`. Collection output is redirected to responder-selected media. Running any live collector still creates operating system and driver side effects, which are disclosed in the log and case summary.

## What VolatileFirst does

VolatileFirst follows Request for Comments (RFC) 3227 and National Institute of Standards and Technology (NIST) Special Publication (SP) 800-86 order-of-volatility guidance:

1. **Phase 0:** Read-only pre-flight before any Random Access Memory (RAM) driver is loaded. Phase 0 does not walk `C:\Users` or export Encrypting File System (EFS) files. The collector warns if it is not running elevated as Administrator.
2. **Phase 1:** RAM capture first, using a responder-supplied signed plug-in. Code Integrity block events are collected after capture.
3. **Phase 2:** Native read-only Windows Application Programming Interface (API) volatile collection, with disk-backed hashing last.
4. **Phase 3:** Live read-only encryption detection and alert, including EFS scanning and optional EFS export after RAM capture. If queries fail, the collector records encryption status unknown and raises a precautionary power-off warning.
5. **Phase 4:** Conditional read-only decrypted logical volume imaging of operator-selected sources only.
6. **Phase 5:** Manifest packaging and a case summary that accompanies, and does not replace, a Federal Rule of Evidence (FRE) 902(11) or 902(14) certification by a qualified person.

## USB layout

```
USB:\
  volatilefirst.exe
  volatilefirst.exe.sha256
  plugins\
    DumpIt.exe
    MagnetRAMCapture.exe
    RamCapturer.exe
    go-winpmem_amd64_1.0-rc2_signed.exe
    ftkimager.exe          (optional)
  output\
    CASE-YYYYMMDD-HHMMSS\
```

Place only responder-supplied plug-ins in `plugins\`. See `plugins/README.md` in the repository, `plugins/README-PLUGINS.txt` in the USB kit, and `docs/RAM-CAPTURE-SETUP-GUIDE.md`.

Do **not** use test-signed WinPmem `v4.1.dev1`. That build requires `bcdedit /set testsigning on` and is rejected.

Use a fresh case folder for every run. VolatileFirst refuses a non-empty existing output folder.

Destination media may be a removable USB flash drive, or an external USB hard disk drive (HDD) or solid-state drive (SSD) that Windows reports as a fixed disk. VolatileFirst identifies those devices by USB bus type. Internal non-USB fixed disks and the target operating system drive remain refused unless `--allow-system-drive-output` is passed.

## Graphical User Interface (GUI)

On Windows, launch `volatilefirst.exe` with no arguments, or pass `--gui`. Run as Administrator.

The native Win32 GUI collects:

- Case identifier (required)
- Examiner name (required)
- Optional legal authority or warrant reference
- Output folder on USB media (defaults to a fresh timestamped folder under `output\`)
- Plug-in folder beside the executable
- Optional clipboard capture (off by default)
- Optional logical volume imaging of named source letters
- Optional Encrypting File System (EFS) logical export
- Optional imaging of already-existing Volume Shadow Copy Service (VSS) snapshots

If encryption is detected or encryption status is unknown, the GUI shows:

**DO NOT POWER OFF OR REBOOT THIS MACHINE**

## Command-Line Interface (CLI)

```
volatilefirst.exe --cli --output E:\output\CASE-001 --plugins E:\plugins --examiner "A. Examiner" --case-id CASE-001
```

or:

```
volatilefirst.exe collect --output E:\output\CASE-001 --examiner "A. Examiner" --case-id CASE-001
```

Verify a packaged case folder:

```
volatilefirst.exe verify E:\output\CASE-001
```

Useful flags:

| Flag | Purpose |
| --- | --- |
| `--cli` | Force CLI mode |
| `--gui` | Force GUI mode |
| `--output` | Destination folder. Required in CLI mode |
| `--plugins` | Plug-in folder. Defaults to `plugins` beside the executable |
| `--examiner` | Required examiner name |
| `--case-id` | Required case identifier |
| `--legal-authority` | Optional warrant or legal authority reference |
| `--agency` | Optional agency |
| `--location` | Optional location |
| `--exhibit-id` | Optional exhibit identifier |
| `--reference-clock-note` | Optional examiner reference-clock note |
| `--reference-clock-offset-seconds` | Optional reference-clock offset |
| `--capture-clipboard` | Opt in to clipboard capture |
| `--image-volumes` | Image decrypted logical volumes. Requires `--image-source` |
| `--image-source` | Image a specific volume, device, or file. Repeatable |
| `--segment-size` | Split raw image segment size in bytes. Capped on File Allocation Table 32-bit (FAT32) |
| `--existing-vss` | Image already-existing VSS snapshots only |
| `--export-efs` | Logical file-level export of EFS flagged files, with an original-path map |
| `--ftk-e01` | Use Exterro Forensic Toolkit (FTK) Imager if present. Requires imaging sources |
| `--allow-system-drive-output` | Override the default refusal to write to the target operating system drive |
| `--include-bitlocker-recovery-passwords` | Opt in to recovery password handling. Off by default |

Exit codes: `0` complete, `1` error, `2` incomplete items, `3` hash mismatch, `4` cancelled.

## Verify hashes with PowerShell

```
Get-FileHash -Algorithm SHA256 .\volatilefirst.exe
Get-Content .\volatilefirst.exe.sha256
volatilefirst.exe verify .\output\CASE-001
```

A standard two-column `SHA256SUMS` file is written beside `manifest.json`.

## Collection package

A completed case folder contains:

- `collection.log`: Coordinated Universal Time (UTC) International Organization for Standardization (ISO) 8601 audit trail
- `manifest.json`, `manifest.sha256`, and `SHA256SUMS`: acquisition hashes when recorded, plus a second verification pass by the same tool
- `case-summary.txt`: plain-English responder summary with a qualified-person certification attachment block
- Phase artifacts under `phase0-preflight.json`, `ram\`, `volatile\`, `encryption\`, and `images\`

Random Access Memory (RAM) images from third-party tools are hashed after the tool finishes. That post-write hash is labeled honestly and is not described as a streaming acquisition hash.

## Build and test

Linux test host. Minimum supported Rust version is 1.85:

```
cargo test
```

Windows x64 cross-compile:

```
cargo build --release --target x86_64-pc-windows-gnu
```

## Validation

Courtroom validation procedures are in `docs/VALIDATION-PLAN.md`. The dated validation report remains pending real-Windows execution.

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

Team roles for [https://github.com/EricWaldrep/volatilefirst](https://github.com/EricWaldrep/volatilefirst):

- Committers and reviewers: [Maintainers](https://github.com/EricWaldrep/volatilefirst/graphs/contributors), Eric L. Waldrep, The Waldrep Company LLC
- Approvers: [Repository Owner](https://github.com/EricWaldrep), Eric L. Waldrep

Privacy policy: This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Optional third-party RAM or imaging plug-ins in `plugins/` are external binaries governed by their respective vendors' policies.

## Limitations

Running any live collector on a running Windows host unavoidably alters volatile memory and operating system execution artifacts such as Prefetch and Amcache. Live logical volume imaging is non-atomic and can include file system smear. VolatileFirst never creates a new VSS snapshot by default because creating one writes to the target disk.

Raw sector imaging of `\\.\X:` leaves EFS files encrypted. Hidden VeraCrypt volumes are invisible unless mounted. Powering off destroys encryption keys in RAM.

Third-party capture tools are external binaries supplied by the responder. VolatileFirst itself is designed to run offline. Authenticode checks use cache-only retrieval and do not claim control over third-party plug-in network behavior.

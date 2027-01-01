# VolatileFirst Validation Plan

This plan covers validation for VolatileFirst version 1 (v1) from The Waldrep Company LLC ([thewaldrepcompany.com](https://thewaldrepcompany.com)). VolatileFirst is a standalone live-response collector. It is not Digital Forensics and Incident Response (DFIR) Toolkit.

The dated validation report is pending real-Windows execution. Until that signed report is attached to a specific executable Secure Hash Algorithm 256-bit (SHA-256), this plan is a pre-validation procedure, not a completed courtroom package.

Each validation run must record the VolatileFirst version, the executable SHA-256, the Windows build, the Universal Serial Bus (USB) file system, the case identifier, and the examiner name.

## Test 1: Redirected-output Virtual Machine (VM) diff with a running control

**Purpose:** Confirm that a default collection writes collector output only to the destination media, while disclosing operating system and driver side effects of running a live collector.

**Setup:**

1. Create a clean Windows 10 22H2 or Windows 11 virtual machine.
2. Boot the virtual machine and take a running-control snapshot or forensic image after the guest has settled, before VolatileFirst is copied or launched.
3. Attach USB or a second virtual disk formatted as New Technology File System (NTFS) or Extended File Allocation Table (exFAT).
4. Copy `volatilefirst.exe` and the `plugins` folder to the USB media.

**Procedure:**

1. Keep the virtual machine running.
2. Run `volatilefirst.exe --cli --output <USB case folder> --plugins <USB plugins folder> --examiner "<name>" --case-id <id>`.
3. Do not pass `--allow-system-drive-output`.
4. Diff the target disk against the running-control snapshot or image.
5. A powered-off baseline may be retained as a secondary note, but it must not be the only baseline because boot and shutdown themselves change the disk.

**Pass criteria:**

- Collection output exists only on the USB destination.
- The target disk diff shows no VolatileFirst output files.
- `collection.log` records that the output path passed the destination policy check.
- A second run that sets `--output` to a path on the system drive without the override is refused and creates no directories.
- A second run that reuses a non-empty case folder is refused and leaves existing files untouched.

**Known live-host caveat:** Any live collector unavoidably alters volatile memory and operating system execution artifacts such as Prefetch and Amcache. The disk diff test is about collector output writes, not about the impossibility of execution artifacts.

## Test 2: Bit-for-bit hash accuracy and fault-injected bad-sector test

**Purpose:** Confirm imaging hashes match a static reference volume imaged with Exterro Forensic Toolkit (FTK) Imager, and that unreadable sectors are retried at 512-byte granularity, zero-filled, and recorded with exact byte offsets.

**Procedure A: Hash accuracy**

1. Prepare a static reference volume or raw file that will not change between acquisitions.
2. Image that source with VolatileFirst.
3. Image the same static source with FTK Imager as the reference tool.
4. Compare the VolatileFirst streaming acquisition SHA-256 and the second verification pass by the same tool with the FTK Imager reference hash.

**Procedure B: Fault injection**

1. Use the automated test `fat32_split_raw_and_bad_sector_logging` in `tests/imager.rs`, or an equivalent laboratory fault injector.
2. Force a read error at a known byte offset.
3. Confirm the imager retries at 512-byte granularity, zero-fills remaining unreadable sectors, sets `incomplete` to true, and records exact byte offsets.

**Procedure C: File Allocation Table 32-bit (FAT32) split and Random Access Memory (RAM) refusal**

1. Write collection output to FAT32 media, or force `--segment-size`.
2. Confirm segments are named `.001`, `.002`, and so on.
3. Confirm a `--segment-size` larger than the FAT32 maximum is capped.
4. Confirm RAM capture to FAT32 is refused when physical memory exceeds 4 gigabytes (GB).

**Pass criteria:**

- Reference hash and VolatileFirst dual-pass hashes match on a clean static source.
- Injected bad sectors are logged with exact offsets and zero-filled after 512-byte retry.
- FAT32 disk images are split and reconstruct to the same hash.
- FAT32 RAM capture above the 4 GB limit is refused.

## Test 3: Live-smear, Hypervisor-Protected Code Integrity (HVCI) block, non-elevated run, and USB disconnect failure tests

**Purpose:** Confirm that expected live-response failures are disclosed and that collection continues or stops safely.

**Procedure A: Live smear disclosure**

1. Image a live Windows system volume.
2. Confirm the imaging sidecar and `case-summary.txt` state that live imaging is non-atomic, that file system smear can occur, and that the volume-locking file system control (`FSCTL_LOCK_VOLUME`) fails on a live operating system volume.
3. Confirm VolatileFirst did not create a new Volume Shadow Copy Service (VSS) snapshot.

**Procedure B: HVCI block**

1. Use a Windows host with HVCI active. Phase 0 must record `Win32_DeviceGuard` `SecurityServicesRunning` containing `2`.
2. Attempt RAM capture with a plug-in that the host blocks.
3. Confirm VolatileFirst records the plug-in SHA-256, Authenticode result, publisher, file version, exit code, and `Microsoft-Windows-CodeIntegrity/Operational` Event ID 3077 or 3076 after RAM capture.
4. Confirm collection continues to Phase 2 rather than aborting.
5. Confirm the RAM artifact is marked incomplete if no image was produced.

**Procedure C: Non-elevated run**

1. Launch VolatileFirst without Administrator elevation.
2. Confirm the collector warns before collection.
3. Confirm encryption status is recorded as unknown if queries fail, and that the precautionary **DO NOT POWER OFF OR REBOOT THIS MACHINE** warning is raised.

**Procedure D: USB disconnect and interrupted packaging**

1. Start a collection that writes to USB media.
2. Disconnect the media during imaging or packaging in a controlled laboratory run.
3. Confirm the failure is logged, partial artifacts are marked incomplete where the collector can still write, and a partial manifest is preserved when possible.

**Pass criteria:**

- Live-smear and VSS disclosures are present.
- HVCI or Code Integrity blocks do not silently abort later phases.
- Non-elevated runs do not claim that no encryption alerts were raised when status is unknown.
- Disconnects and partial artifacts are marked incomplete.

## Test 4: Volatile cross-check on Windows 10 22H2 and Windows 11 24H2/25H2

**Purpose:** Confirm Phase 0 through Phase 3 artifacts are plausible against independent live-response references.

**Hosts:**

- Windows 10 22H2
- Windows 11 24H2
- Windows 11 25H2

**Cross-check items:**

- Coordinated Universal Time (UTC) clock, time zone name, UTC offset, daylight saving state, uptime, operating system build, user, and elevation
- HVCI status
- Transmission Control Protocol (TCP) and User Datagram Protocol (UDP) connections, including Internet Protocol version 6 (IPv6), with owning Process Identifier (PID)
- Address Resolution Protocol (ARP) table, routing table, Domain Name System (DNS) resolver cache, and Network Basic Input/Output System (NetBIOS) name cache
- Server Message Block (SMB) sessions, mapped drives, and share or connection records
- Process list, loaded Dynamic-Link Libraries (DLLs), sessions, and volume mappings
- BitLocker `GetConversionStatus` and `GetProtectionStatus` live values
- Suspended BitLocker and Windows Device Encryption waiting for activation (`ConversionStatus = 1` and `ProtectionStatus = 0`)
- VeraCrypt or TrueCrypt driver and mount indicators
- Encrypting File System (EFS) `FILE_ATTRIBUTE_ENCRYPTED` findings

**Pass criteria:**

- Phase order is preserved: pre-flight, then RAM, then volatile Application Programming Interface (API) collection, then encryption, then optional imaging, then packaging.
- Disk-backed hashing occurs last in Phase 2.
- Independent tools report materially consistent volatile state, with differences explained by collection timing.
- Encryption detection raises **DO NOT POWER OFF OR REBOOT THIS MACHINE** in both Graphical User Interface (GUI) and Command-Line Interface (CLI) modes.
- A normal collection produces matching `collection.log` hashes after the log is closed.

## Test 4A: Optional exports, clocks, and vendor tool versions

1. Request `--export-efs` and confirm EFS files are scanned only after RAM capture, written with exclusive creation, mapped to original paths, and entered in the hash ledger.
2. Request `--include-bitlocker-recovery-passwords` only under recorded legal authority. Confirm recovery passwords are written to the sensitive artifact only when real password data is retrieved.
3. Record the host time zone name, UTC offset, daylight saving state, and any examiner reference-clock offset.
4. Record the current vendor version of each RAM plug-in used, its publisher subject, and its SHA-256.

## Test 5: Dated validation report template

**Status: pending real-Windows execution.** Complete one report per validated build and retain it under The Waldrep Company LLC records. Do not treat this blank template as a completed validation.

```
VolatileFirst Validation Report
Status: PENDING REAL-WINDOWS EXECUTION
Company: The Waldrep Company LLC
Website: https://thewaldrepcompany.com
Product: VolatileFirst
Version: 1.0.0
Executable SHA-256:
Validation date (Coordinated Universal Time (UTC)):
Examiner:
Case identifier:
Laboratory location:

Host matrix:
- Windows 10 22H2 build:
- Windows 11 24H2 build:
- Windows 11 25H2 build:

Universal Serial Bus (USB) media:
- Capacity:
- File system:
- Serial or asset tag:

Test 1 redirected-output Virtual Machine (VM) diff: PASS / FAIL
Notes:

Test 2 hash accuracy and bad-sector injection: PASS / FAIL
Reference tool: Exterro Forensic Toolkit (FTK) Imager
Reference SHA-256:
VolatileFirst acquisition SHA-256:
VolatileFirst verification SHA-256:
Notes:

Test 3 live-smear / Hypervisor-Protected Code Integrity (HVCI) / non-elevated / Universal Serial Bus (USB) disconnect: PASS / FAIL
Notes:

Test 4 volatile cross-check: PASS / FAIL
Notes:

Scientific Working Group on Digital Evidence (SWGDE) Data Integrity v2.0 disclosure acknowledged: YES / NO
Federal Rule of Evidence (FRE) 902(14) packet reviewed: YES / NO

Examiner signature:
Reviewer signature:
```

## Items that require live Windows validation

The Linux `cargo test` suite covers order of volatility, File Allocation Table 32-bit (FAT32) split imaging, bad-sector offset logging, dual-pass manifests, encryption classification, RAM plug-in policy, refused destinations, existing case folder refusal, final log hash integrity, and Command-Line Interface (CLI) parsing. The following items require a live Windows 10 or Windows 11 virtual machine:

- Native Win32 Graphical User Interface (GUI)
- Authenticode verification of real signed plug-ins
- Win32_DeviceGuard Hypervisor-Protected Code Integrity (HVCI) query
- BitLocker Windows Management Instrumentation (WMI) method calls
- `\\.\X:` read-only volume imaging
- Microsoft-Windows-CodeIntegrity/Operational event capture
- Clipboard, Network Basic Input/Output System (NetBIOS), and Domain Name System (DNS) cache collectors
- Non-elevated encryption-status-unknown behavior
- FAT32 RAM refusal on a real Windows host

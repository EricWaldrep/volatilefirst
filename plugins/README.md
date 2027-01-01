# VolatileFirst plug-in folder

Place responder-supplied, vendor-signed Random Access Memory (RAM) acquisition tools in this folder on the Universal Serial Bus (USB) drive. VolatileFirst does not ship third-party acquisition binaries.

Search order:

1. Magnet DumpIt for Windows (`DumpIt.exe`)
2. Magnet RAM Capture (`MagnetRAMCapture.exe`) in silent Command-Line Interface (CLI) mode
3. Belkasoft Live RAM Capturer (`RamCapturer.exe`)
4. Legacy production-signed WinPmem (`go-winpmem_amd64_1.0-rc2_signed.exe` only)

Do not place test-signed WinPmem `v4.1.dev1` on production evidence media. That build requires `bcdedit /set testsigning on` and is rejected.

Optional Expert Witness Format (E01) adapter:

- Exterro Forensic Toolkit (FTK) Imager command-line binary (`ftkimager.exe`)

VolatileFirst hashes each plug-in with Secure Hash Algorithm 256-bit (SHA-256), verifies the Authenticode signature with cache-only retrieval, records publisher subject and file version, and refuses publishers outside the pinned allowlist unless the hash is listed in `allowlist.sha256`.

Official vendor download pages are listed in `docs/RAM-CAPTURE-SETUP-GUIDE.md`.

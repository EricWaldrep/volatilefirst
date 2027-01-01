# VolatileFirst memory capture setup guide

Private draft for review. Not published.

The free VolatileFirst download does not include third-party memory capture tools. If you want to capture Random Access Memory (RAM), download one of the tools below and add it yourself. Set this up on your own preparation computer before you go to the scene.

## 1. Download one tool from its vendor

You only need one tool. If you add more than one, VolatileFirst tries them in the order listed below.

1. [Magnet DumpIt for Windows](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/). Save the 64-bit executable as `DumpIt.exe`.
2. [Magnet RAM Capture](https://www.magnetforensics.com/resources/magnet-ram-capture/). Save the executable as `MagnetRAMCapture.exe`. Magnet asks you to complete a form to receive this download.
3. [Belkasoft Live RAM Capturer](https://belkasoft.com/ram-capturer). Save the 64-bit executable as `RamCapturer.exe`. Retain any supporting files that came with it.

Use a signed copy obtained directly from the vendor, and follow the vendor's license terms.

## 2. Copy it to your Universal Serial Bus (USB) drive

Extract the vendor download first if it arrives as a compressed archive. Rename the executable copy to the file name listed above. Vendor downloads can use different names, such as `MRCv120.exe` for Magnet RAM Capture or `RamCapture64.exe` for Belkasoft, and VolatileFirst does not recognize those names.

Place the executable directly inside the `plugins` folder beside `volatilefirst.exe`. VolatileFirst does not scan subfolders.

```text
E:\VolatileFirst\
  volatilefirst.exe
  plugins\
    DumpIt.exe
  output\
```

Replace `E:` with your drive letter. If you placed VolatileFirst inside a folder rather than at the root of the drive, use that folder for all three locations.

Make sure the drive has more free space than the size of the target computer's memory, plus room for the other collected data. Use Extended File Allocation Table (exFAT) or New Technology File System (NTFS). Do not save the memory capture tool or collection output onto the target computer's drive. File Allocation Table 32-bit (FAT32) cannot hold a RAM image larger than 4 gigabytes (GB).

## 3. Run VolatileFirst

Run `volatilefirst.exe` as Administrator. Enter the case identifier and examiner name, and confirm that the output folder is a fresh folder on your USB drive and that the plug-in folder points to the `plugins` folder you prepared.

From the Command-Line Interface (CLI), the equivalent command is:

```text
E:\VolatileFirst\volatilefirst.exe --cli --output E:\VolatileFirst\output\TEST-001 --plugins E:\VolatileFirst\plugins --examiner "A. Examiner" --case-id TEST-001
```

Before launching a tool, VolatileFirst records its Secure Hash Algorithm 256-bit (SHA-256) hash and checks its Authenticode signature with cache-only retrieval. It refuses test-signed tools, tools whose signature verification fails, and tools whose publisher is not on the pinned allowlist unless the file hash is listed in `plugins\allowlist.sha256`.

## 4. Check the result

Open `case-summary.txt` and `collection.log` in the output folder, and check the `ram` folder for the memory image.

Verify the executable and the case folder:

```text
Get-FileHash -Algorithm SHA256 E:\VolatileFirst\volatilefirst.exe
E:\VolatileFirst\volatilefirst.exe verify E:\VolatileFirst\output\TEST-001
```

If no tool is present, or every tool fails, VolatileFirst continues with the rest of the collection and marks the memory image incomplete. Empty RAM outputs are rejected. If your tool was skipped, confirm its file name and location and check `collection.log` for signature or launch errors. Windows memory protection can also block memory capture drivers.

## Before using the kit on a case

Run the selected tool once on a Windows test computer. Compatibility with the vendor's current downloads has not yet been confirmed on a real Windows machine.

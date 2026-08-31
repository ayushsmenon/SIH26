# ForensiX
### Unified Forensic Sanitization & Data Recovery Platform

> Securely sanitize sensitive data. Recover deleted evidence. Audit every operation.  
> Built in C++17 for Windows — direct hardware access, no middleware.

---

## What it does

ForensiX combines two capabilities that are usually separate products:

**Secure erasure** — sanitize storage following government-informed standards to reduce the practical recoverability of sensitive data.

**Forensic recovery** — scan raw storage to find and reconstruct deleted files that the operating system can no longer see.

Both sides share a single **integrity and audit layer** — every operation is logged, every tracked file is cryptographically fingerprinted, and the log itself is tamper-evident.

---

## Features

### Secure Data Erasure
- **Hardware-level NVMe wipe** — issues sanitize commands via `IOCTL_STORAGE_PROTOCOL_COMMAND`, bypassing the OS entirely
- **ATA Secure Erase** — Enhanced Security Erase via ATA pass-through for supported drives
- **Multi-pass software sanitization** — zero, complement, and pseudorandom overwrite passes informed by DoD 5220.22-M, with Shannon entropy verification on sampled sectors post-wipe
- **Software clear fallback** — single-pass zero overwrite for legacy rotational media where hardware sanitization is unavailable
- **File & folder shredding** — overwrites content, randomizes filename, resets timestamps before deletion
- **Slack space scrubbing** — overwrites unused bytes at the end of physical clusters without touching the active file

### Forensic File Recovery
- **Raw sector scan** — opens `\\.\PhysicalDrive` directly, finds deleted data the filesystem no longer indexes
- **$Bitmap acceleration** — fetches the NTFS volume bitmap and skips allocated clusters, scanning only deleted space
- **Multi-threaded carving** — splits read buffers across CPU cores for parallel signature matching
- **Bifragment gap recovery** — reconstructs files split across non-contiguous sectors (PDFs, JPEGs, and others)
- **Forensic signature catalog** — recovers documents, images, databases (SQLite), event logs (`.evtx`), Registry hives, and more
- **NTFS artifact parsing** — reads `$MFT` records and `$UsnJrnl` entries for file activity timeline reconstruction

### Integrity & Audit
- **HMAC-SHA256 parity vault** — every tracked file gets a keyed cryptographic fingerprint stored in a hidden `.forensic_parity.vault`; unexpected modification or deletion triggers a tamper alarm
- **Hash-chained audit log** — each log entry's signature covers the previous entry; deleting any single line breaks the chain from that point forward
- **SHA-256 + FNV-1a64 dual-hash manifests** — generated automatically for all recovered artifacts
- **Real-time directory watcher** — `ReadDirectoryChangesW`-based monitor flags unauthorized file changes live
- **Write-blocker check** — verifies evidence drives are mounted read-only before any recovery operation
- **Timestomp detection** — scans for unnatural timestamp patterns used to hide attacker activity

---

## Standards

| Standard | Coverage |
|---|---|
| NIST SP 800-88 Rev.1 | Sanitization workflows informed by Clear and Purge guidance |
| DoD 5220.22-M | Multi-pass software overwrite sequence informed by this standard |
| RFC 2104 | HMAC construction for parity vault |
| FIPS 180-4 | SHA-256 implementation (hand-rolled, no external library) |

---

## Requirements

| Requirement | Minimum |
|---|---|
| OS | Windows 10 / Windows 11 |
| Compiler | MinGW-w64 GCC 10.0+ **with POSIX thread model**, or MSVC 2019+ |
| Privileges | Administrator (required for raw device access) |
| Architecture | x86-64 |

> **MinGW thread model matters.**  
> Run `g++ -v` and check `Thread model:` in the output.  
> If it says `win32`, threading primitives won't compile. You need the **posix** variant.  
> Install via MSYS2: `pacman -S mingw-w64-x86_64-gcc` (uses posix threads by default).

---

## Build

Open PowerShell **as Administrator**, navigate to the `SIH26` folder, and run:

```powershell
g++ -std=c++17 -O3 -mwindows -static -static-libgcc -static-libstdc++ -DNOMINMAX `
    -ICommon -IDriveEraserModule -IFileEraserModule -IFileCarverModule `
    main.cpp `
    Common/AuditLogger.cpp `
    Common/UIManager.cpp `
    Common/ForensicIntegrityEngine.cpp `
    DriveEraserModule/DeviceEnumerator.cpp `
    DriveEraserModule/SanitizationEngine.cpp `
    DriveEraserModule/VerificationModule.cpp `
    DriveEraserModule/HardwareSanitizationEngine.cpp `
    DriveEraserModule/DriveEraser.cpp `
    FileEraserModule/FileShredder.cpp `
    FileEraserModule/MetadataCleanser.cpp `
    FileEraserModule/BatchProcessor.cpp `
    FileEraserModule/FileEraser.cpp `
    FileEraserModule/SlackSpaceScrubber.cpp `
    FileCarverModule/SignatureScanner.cpp `
    FileCarverModule/FileClassifier.cpp `
    FileCarverModule/FragmentReconstructor.cpp `
    FileCarverModule/JournalArtifactParser.cpp `
    FileCarverModule/TimestompDetector.cpp `
    FileCarverModule/FileCarver.cpp `
    -lgdi32 -lcomctl32 -lcomdlg32 -lshlwapi `
    -o ForensiX.exe
```

**Flag reference:**

| Flag | Why |
|---|---|
| `-O3` | Maximum compiler optimization |
| `-mwindows` | Win32 GUI subsystem — suppresses the console window |
| `-static -static-libgcc -static-libstdc++` | Bundles the runtime — output runs on machines without MinGW installed |
| `-DNOMINMAX` | Prevents Windows.h from defining `min`/`max` macros that conflict with `std::` |

---

## Project structure

```
SIH26/
├── Common/
│   ├── AuditLogger          — hash-chained audit log + HMAC parity vault
│   ├── ForensicIntegrityEngine — SHA-256, HMAC-SHA256, dual-hash manifests
│   └── UIManager            — Win32 GUI layer
├── DriveEraserModule/
│   ├── DriveEraser          — main sanitization pipeline (NVMe → ATA → software)
│   ├── HardwareSanitizationEngine — NVMe/ATA IOCTL commands
│   ├── SanitizationEngine   — software overwrite passes
│   ├── VerificationModule   — post-wipe read-back + entropy check
│   └── DeviceEnumerator     — physical device discovery and size resolution
├── FileEraserModule/
│   ├── FileEraser           — file shredding coordinator
│   ├── FileShredder         — multi-pass content overwrite
│   ├── MetadataCleanser     — filename randomization + timestamp reset
│   ├── SlackSpaceScrubber   — cluster slack overwrite
│   └── BatchProcessor       — directory-level batch shredding
└── FileCarverModule/
    ├── FileCarver           — raw sector scan + $Bitmap acceleration + threading
    ├── SignatureScanner     — file type signature catalog
    ├── FileClassifier       — entropy scoring + integrity confidence
    ├── FragmentReconstructor — bifragment gap recovery
    ├── JournalArtifactParser — $MFT + $UsnJrnl artifact extraction
    └── TimestompDetector    — unnatural timestamp pattern detection
```

---

## Known limitations

- **Windows only** — all device access uses Win32 IOCTLs. A Linux port would require replacing the IOCTL layer with `/dev/sd*` and `ioctl()` equivalents.
- **No kernel write blocker** — the current write-blocker check tests for write access but does not enforce it at kernel level. A KMDF filter driver is on the roadmap.
- **NVMe verification is command-level** — we confirm the sanitize command was accepted but do not perform a full read-back on NVMe (hardware crypto-erase makes read-back meaningless, but we plan to poll the sanitize status register to confirm completion).
- **Bifragment carving is heuristic** — handles two-fragment files within a bounded scan window. Full fragmentation-aware recovery requires NTFS runlist parsing (on roadmap).
- **Secret key is currently static** — the HMAC key is application-controlled. Roadmap includes Argon2id-derived keys from a user passphrase.

---

## Roadmap

- [ ] SMART attribute query — detect reallocated sectors before erasure
- [ ] NVMe sanitize status register polling — confirm hardware erase completion
- [ ] KMDF filter driver — enforce kernel-level write blocking for evidence drives  
- [ ] Argon2id key derivation — replace static HMAC key with passphrase-derived key
- [ ] Full NTFS runlist parsing — fragment-aware file recovery
- [ ] Linux port — replace Win32 IOCTL layer

---

## Compared to existing tools

> Note: competitor claims below are based on publicly documented features of each tool's latest release. Only features we have directly verified are listed.

| Feature | Recuva | Eraser | FTK Imager | ForensiX |
|---|:---:|:---:|:---:|:---:|
| Unified erase + recovery | ❌ | ❌ | ❌ | ✅ |
| NVMe / ATA hardware sanitization | ❌ | ❌ | ❌ | ✅ |
| $Bitmap-accelerated deleted-space scan | ❌ | ❌ | ❌ | ✅ |
| Bifragment gap file carving | ❌ | ❌ | ❌ | ✅ |
| HMAC-SHA256 keyed tamper vault | ❌ | ❌ | ❌ | ✅ |
| Hash-chained audit log | ❌ | ❌ | ❌ | ✅ |
| Real-time filesystem tamper detection | ❌ | ❌ | ❌ | ✅ |
| Evidence hash manifests (SHA-256) | ❌ | ❌ | ✅ | ✅ |
| Multi-pass software overwrite | ❌ | ✅ | ❌ | ✅ |
| File recovery from raw storage | ✅ | ❌ | ✅ | ✅ |
| Open source | ✅ | ✅ | ❌ | ✅ |

---

## Built for

Smart India Hackathon 2026  
Problem Statement: Design and Development of an Integrated Secure Data Erasure and Advanced File Recovery Tool for Digital Forensics and Data Sanitization

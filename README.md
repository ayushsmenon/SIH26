# Unified Forensic Sanitization & Data Recovery Platform

A comprehensive C++ application built for cybersecurity professionals and forensic investigators. It provides tools for both secure, permanent data destruction (to prevent unauthorized recovery) and advanced forensic file recovery (to retrieve evidence from damaged or formatted media). 

## Key Features Implemented

### 1. Secure Data Erasure (Anti-Recovery)
*   **Hardware-Level NVMe & ATA Wipe:** Bypasses software layers to directly purge NAND flash blocks via `IOCTL_STORAGE_PROTOCOL_COMMAND`.
*   **Multi-Pass Drive Sanitization:** Erases entire drives using the DoD 5220.22-M (3-pass) and NIST SP 800-88 Purge standards.
*   **File & Folder Shredding:** Securely deletes individual files and scrubs metadata (randomizes file names and resets timestamps) so not even the filenames can be recovered.
*   **Cluster & RAM Slack Purging:** Overwrites "slack space"—the hidden, unused bytes at the end of a physical cluster—without harming the active file.

### 2. Forensic File Carving & Recovery
*   **Raw Sector Deep Scan:** Accesses physical storage devices directly (via `\\.\PhysicalDrive`) to find deleted data that the operating system can no longer see.
*   **Bifragment Gap Carving:** Intelligently pieces together fragmented files (like PDFs and JPEGs) that are broken across non-contiguous clusters.
*   **Forensic Signature Catalog:** Recovers multimedia, documents, and system artifacts (like `.evtx` logs, Registry Hives, and SQLite databases).
*   **MFT & Journal Timeline Reconstruction:** Parses NTFS Master File Table (`$MFT`), Update Sequence Number Journals (`$UsnJrnl`), and Volume Shadow Copies (VSS) to build a timeline of when files were deleted or modified.

### 3. Evidential Integrity & Security
*   **Tamper-Resistant Parity Vault:** Stores a hidden, key-tied HMAC checksum (`.forensic_parity.vault`) on the drive. If a file is modified or deleted normally (instead of securely shredded), the system flags an "Unauthorized Deletion" alert.
*   **Software Write-Blocker Mode:** Strictly blocks write access while mounting physical evidence drives to ensure data remains legally defensible in court.
*   **Dual-Hash Manifests:** Automatically generates SHA-256 and FNV-1a64 checksums for all recovered digital evidence.
*   **Anti-Forensic Timestomp Detection:** Scans directories to detect unnatural timestamp manipulation (e.g., nanosecond zeroing or modification dates older than creation dates) used by hackers to hide their tracks.

## Tech Stack & Requirements
*   **Language:** C++17
*   **Platform:** Windows 10/11 (Requires Administrator Privileges for physical drive access)
*   **Compiler:** MinGW-w64 (GCC 10.0+) or MSVC

## How to Compile (MinGW PowerShell)

Open PowerShell as an Administrator, navigate to the `SIH26` directory, and run the following command to compile the entire project into a single executable:

```powershell
g++ -std=c++17 -O3 -mwindows -static -static-libgcc -static-libstdc++ -DNOMINMAX -ICommon -IDriveEraserModule -IFileEraserModule -IFileCarverModule `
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
    -lgdi32 -lcomctl32 -lcomdlg32 -lshlwapi -o DriveEraser.exe

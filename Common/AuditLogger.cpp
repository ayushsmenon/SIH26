#include "AuditLogger.hpp"
#include "ForensicIntegrityEngine.hpp"
#include "UIMessages.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <thread>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif

#if defined(_WIN32)
#include <windows.h>
#endif

// =============================================================================
// Singleton
// =============================================================================

AuditLogger& AuditLogger::getInstance() {
    static AuditLogger instance;
    return instance;
}

AuditLogger::AuditLogger() : secretKey(0xA5F3C291B874DE13ULL) {
    logFile.open("audit_trail.log", std::ios::app);
}

AuditLogger::~AuditLogger() {
    stopContinuousWatcher();
    if (logFile.is_open()) logFile.close();
}

void AuditLogger::setSecretKey(uint64_t key) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    secretKey = key;
}

// =============================================================================
// Internal helpers
// =============================================================================

// Thread-safe timestamp — uses localtime_s instead of localtime
std::string AuditLogger::getTimestamp() {
    auto now     = std::chrono::system_clock::now();
    auto in_time = std::chrono::system_clock::to_time_t(now);
    struct tm tm_info = {};
    localtime_s(&tm_info, &in_time);
    std::stringstream ss;
    ss << std::put_time(&tm_info, "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

// FNV-1a keyed with secretKey.
// Used ONLY for hash-chaining log entries — not for file content integrity.
std::string AuditLogger::computeChecksum(const std::string& input) {
    uint64_t hash = secretKey;
    for (char c : input) {
        hash ^= static_cast<uint8_t>(c);
        hash *= 1099511628211ULL;
    }
    std::stringstream ss;
    ss << std::hex << std::setw(16) << std::setfill('0') << hash;
    return ss.str();
}

// FNV over all parity vault records — detects direct edits to the vault file.
std::string AuditLogger::computeVaultIntegrity() {
    uint64_t sig = secretKey;
    for (const auto& r : parityVault) {
        std::string line = r.filePath + r.hmacSignature + r.state;
        for (char c : line) {
            sig ^= static_cast<uint8_t>(c);
            sig *= 1099511628211ULL;
        }
    }
    std::stringstream ss;
    ss << std::hex << std::setw(16) << std::setfill('0') << sig;
    return ss.str();
}

// =============================================================================
// HMAC-SHA256 — delegates to ForensicIntegrityEngine
// SHA256 internals stay private there. AuditLogger just passes its secretKey.
// =============================================================================

std::string AuditLogger::computeKeyedHMAC(const std::string& filePath) {
    return ForensicIntegrityEngine::computeHMACSHA256(filePath, secretKey);
}

// =============================================================================
// Hash-chained log()
// Format: <timestamp> | [MODULE] | ACTION | STATUS | DETAILS | CHAIN:<sig>
// Each sig covers (previousEntryHash + this record) — deleting any line
// breaks the chain for every entry that follows it.
// =============================================================================

void AuditLogger::log(const std::string& module, const std::string& action,
                      const std::string& status, const std::string& details) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::string ts     = getTimestamp();
    std::string record = ts + " | [" + module + "] | " + action + " | " + status + " | " + details;

    std::string chainInput = previousEntryHash + record;
    std::string sig        = computeChecksum(chainInput);
    previousEntryHash      = sig;

    if (logFile.is_open()) {
        logFile << record << " | CHAIN:" << sig << "\n";
        logFile.flush();
    }
}

// =============================================================================
// Parity vault — register / update / erase / verify
// Public signatures unchanged — no other module is affected.
// =============================================================================

void AuditLogger::registerParityRecord(const std::string& filePath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::error_code ec;
    uint64_t sz = std::filesystem::file_size(filePath, ec);
    if (ec) sz = 0;

    std::string hmac = computeKeyedHMAC(filePath);

    for (auto& rec : parityVault) {
        if (rec.filePath == filePath) {
            rec.fileSize      = sz;
            rec.hmacSignature = hmac;
            rec.state         = "ACTIVE_TRACKED";
            rec.timestamp     = getTimestamp();
            log("PARITY_VAULT", "UPDATE_RECORD", "OK", filePath);
            return;
        }
    }

    parityVault.push_back({filePath, sz, hmac, "ACTIVE_TRACKED", getTimestamp()});
    log("PARITY_VAULT", "REGISTER_KEYED", "OK", filePath + " | HMAC-SHA256:" + hmac);
}

void AuditLogger::markRecordAsErased(const std::string& filePath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    for (auto& rec : parityVault) {
        if (rec.filePath == filePath) {
            rec.state         = "SECURELY_ERASED_VERIFIED";
            // 64 hex zeros = cleared SHA256-width HMAC slot
            rec.hmacSignature = std::string(64, '0');
            rec.timestamp     = getTimestamp();
            log("PARITY_VAULT", "STATE_CHANGE", "SUCCESS", filePath + " -> SECURELY_ERASED");
            return;
        }
    }
}

bool AuditLogger::verifyTamperResistance(const std::string& filePath, std::string& outStatus) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::error_code ec;
    bool exists = std::filesystem::exists(filePath, ec);

    for (const auto& rec : parityVault) {
        if (rec.filePath == filePath) {
            if (!exists) {
                if (rec.state == "SECURELY_ERASED_VERIFIED") {
                    outStatus = "LEGITIMATE_SECURE_ERASE";
                    return true;
                } else {
                    outStatus = "FLAGGED_UNAUTHORIZED_DELETION";
                    log("TAMPER_ALARM", "INTEGRITY_VIOLATION", "CRITICAL",
                        filePath + " was removed without sanctioned secure shredding!");
                    return false;
                }
            }

            std::string currentHMAC = computeKeyedHMAC(filePath);
            if (currentHMAC == rec.hmacSignature) {
                outStatus = "INTEGRITY_INTACT";
                return true;
            } else {
                outStatus = "FLAGGED_MODIFIED_DATA";
                log("TAMPER_ALARM", "INTEGRITY_VIOLATION", "CRITICAL",
                    filePath + " payload content has been altered!");
                return false;
            }
        }
    }

    outStatus = "UNTRACKED_FILE";
    return true;
}

// =============================================================================
// Vault persistence — tab-delimited with self-integrity footer
// =============================================================================

void AuditLogger::saveVaultToDisk(const std::string& rootDirectory) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);

    std::string vaultPath = rootDirectory;
    if (!vaultPath.empty() && vaultPath.back() != '\\' && vaultPath.back() != '/')
        vaultPath += "\\";
    vaultPath += ".forensic_parity.vault";

    std::ofstream out(vaultPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return;

    for (const auto& r : parityVault) {
        out << r.filePath      << "\t"
            << r.fileSize      << "\t"
            << r.hmacSignature << "\t"
            << r.state         << "\t"
            << r.timestamp     << "\n";
    }

    // Self-integrity footer — any direct edit to the vault file invalidates this
    out << "VAULT_INTEGRITY:" << computeVaultIntegrity() << "\n";
    out.close();

#if defined(_WIN32)
    SetFileAttributesA(vaultPath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
#endif
    log("PARITY_VAULT", "PERSIST_TO_DRIVE", "SUCCESS", vaultPath);
}

void AuditLogger::loadVaultFromDisk(const std::string& rootDirectory) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);

    std::string vaultPath = rootDirectory;
    if (!vaultPath.empty() && vaultPath.back() != '\\' && vaultPath.back() != '/')
        vaultPath += "\\";
    vaultPath += ".forensic_parity.vault";

    std::ifstream in(vaultPath, std::ios::binary);
    if (!in.is_open()) return;

    parityVault.clear();
    std::string line;
    std::string storedIntegrity;

    while (std::getline(in, line)) {
        if (line.empty()) continue;

        // Integrity footer is always the last line
        if (line.rfind("VAULT_INTEGRITY:", 0) == 0) {
            storedIntegrity = line.substr(16);
            continue;
        }

        std::stringstream ss(line);
        ParityRecord r;
        std::string sizeStr;

        std::getline(ss, r.filePath,      '\t');  // field 1: path
        std::getline(ss, sizeStr,         '\t');  // field 2: size (string -> uint64)
        std::getline(ss, r.hmacSignature, '\t');  // field 3: HMAC
        std::getline(ss, r.state,         '\t');  // field 4: state
        std::getline(ss, r.timestamp);            // field 5: timestamp

        if (r.filePath.empty()) continue;

        try {
            r.fileSize = std::stoull(sizeStr);
        } catch (...) {
            r.fileSize = 0;
        }

        parityVault.push_back(r);
    }

    // Verify vault self-integrity before trusting any record
    if (!storedIntegrity.empty()) {
        std::string recomputed = computeVaultIntegrity();
        if (recomputed != storedIntegrity) {
            log("TAMPER_ALARM", "VAULT_INTEGRITY", "CRITICAL",
                "Vault file tampered or corrupted — all records rejected: " + vaultPath);
            parityVault.clear();
            return;
        }
    }

    log("PARITY_VAULT", "LOAD_FROM_DRIVE", "SUCCESS",
        "Loaded " + std::to_string(parityVault.size()) + " verified records.");
}

// =============================================================================
// Real-time directory watcher
// isWatching is std::atomic<bool> — safe across main thread and watcher thread
// =============================================================================

void AuditLogger::startContinuousWatcher(const std::string& directoryToWatch, void* hwndNotify) {
    stopContinuousWatcher();
    isWatching       = true;
    watchedDirectory = directoryToWatch;

    std::thread([this, directoryToWatch, hwndNotify]() {
        HANDLE hDir = CreateFileA(
            directoryToWatch.c_str(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

        if (hDir == INVALID_HANDLE_VALUE) {
            isWatching = false;
            return;
        }

        std::vector<uint8_t> buffer(64 * 1024);
        DWORD bytesReturned = 0;

        while (isWatching) {
            if (!ReadDirectoryChangesW(
                    hDir, buffer.data(), static_cast<DWORD>(buffer.size()), TRUE,
                    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                    &bytesReturned, NULL, NULL) || bytesReturned == 0) {
                continue;
            }

            DWORD offset = 0;
            do {
                auto* fni = reinterpret_cast<FILE_NOTIFY_INFORMATION*>(&buffer[offset]);
                std::wstring wname(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                std::string  fname(wname.begin(), wname.end());

                if (fname != ".forensic_parity.vault") {
                    std::string fullPath    = directoryToWatch + "\\" + fname;
                    std::string statusResult;

                    if (fni->Action == FILE_ACTION_REMOVED || fni->Action == FILE_ACTION_MODIFIED) {
                        bool legitimate = verifyTamperResistance(fullPath, statusResult);
                        if (!legitimate) {
                            std::string alertMsg = (fni->Action == FILE_ACTION_REMOVED)
                                ? "[CRITICAL TAMPER ALARM] Unauthorized deletion: " + fullPath
                                : "[CRITICAL TAMPER ALARM] Unauthorized modification: " + fullPath;

                            auto* msgAlloc = new std::string(alertMsg);
                            if (hwndNotify) {
                                PostMessageA((HWND)hwndNotify, WM_APP_APPEND_LOG, (WPARAM)msgAlloc, 0);
                                PostMessageA((HWND)hwndNotify, WM_APP_VAULT_ALERT, 0, 0);
                            }
                        }
                    }
                }

                if (fni->NextEntryOffset == 0) break;
                offset += fni->NextEntryOffset;
            } while (offset < bytesReturned);
        }

        CloseHandle(hDir);
    }).detach();
}

void AuditLogger::stopContinuousWatcher() {
    isWatching = false;
}

// =============================================================================
// Report generation — ForensiX branded header
// =============================================================================

void AuditLogger::generateReport(const std::string& outputPath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::ifstream src("audit_trail.log", std::ios::binary);
    std::ofstream dst(outputPath, std::ios::binary);

    dst << "================================================================================\n"
        << "  ForensiX  |  Unified Forensic Sanitization & Recovery Platform\n"
        << "================================================================================\n"
        << "  Report Type  : Integrity Audit & Evidence Chain-of-Custody Manifest\n"
        << "  Generated    : " << getTimestamp() << "\n"
        << "  Erasure Std  : NIST SP 800-88 Rev.1 | DoD 5220.22-M\n"
        << "  Hash Algo    : HMAC-SHA256 (RFC 2104) + FNV-1a64 Triage\n"
        << "  Log Integrity: Hash-Chained Audit Entries (tamper-evident)\n"
        << "  Vault Status : Tamper-Resistant Parity Vault | Write-Blocker Enforced\n"
        << "================================================================================\n\n"
        << "--- PARITY VAULT ENTRIES (" << parityVault.size() << " records) ---\n";

    for (const auto& p : parityVault) {
        dst << "  [" << p.state << "]\n"
            << "   Path      : " << p.filePath  << "\n"
            << "   Size      : " << p.fileSize  << " bytes\n"
            << "   HMAC-SHA256: " << p.hmacSignature << "\n"
            << "   Timestamp : " << p.timestamp << "\n\n";
    }

    dst << "--- AUDIT TRAIL (hash-chained entries) ---\n";
    if (src.is_open()) dst << src.rdbuf();

    dst << "\n================================================================================\n"
        << "  END OF REPORT — ForensiX\n"
        << "================================================================================\n";
}
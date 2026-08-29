#include <chrono>
#include <filesystem>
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

#include "AuditLogger.hpp"
#include "UIMessages.hpp"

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

std::string AuditLogger::getTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto in_time = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::localtime(&in_time), "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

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

std::string AuditLogger::computeKeyedHMAC(const std::string& filePath) {
    std::ifstream stream(filePath, std::ios::binary);
    if (!stream.is_open()) return "FILE_UNREADABLE";

    uint64_t hash = secretKey;
    char buffer[65536];
    while (stream.read(buffer, sizeof(buffer)) || stream.gcount() > 0) {
        for (std::streamsize i = 0; i < stream.gcount(); ++i) {
            hash ^= static_cast<uint8_t>(buffer[i]);
            hash *= 1099511628211ULL;
        }
    }
    std::stringstream ss;
    ss << std::hex << std::setw(16) << std::setfill('0') << hash;
    return ss.str();
}

void AuditLogger::registerParityRecord(const std::string& filePath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::error_code ec;
    uint64_t sz = std::filesystem::file_size(filePath, ec);
    if (ec) sz = 0;

    std::string hmac = computeKeyedHMAC(filePath);
    for (auto& rec : parityVault) {
        if (rec.filePath == filePath) {
            rec.fileSize = sz;
            rec.hmacSignature = hmac;
            rec.state = "ACTIVE_TRACKED";
            rec.timestamp = getTimestamp();
            log("PARITY_VAULT", "UPDATE_RECORD", "OK", filePath);
            return;
        }
    }

    parityVault.push_back({filePath, sz, hmac, "ACTIVE_TRACKED", getTimestamp()});
    log("PARITY_VAULT", "REGISTER_KEYED", "OK", filePath + " | HMAC:" + hmac);
}

void AuditLogger::markRecordAsErased(const std::string& filePath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    for (auto& rec : parityVault) {
        if (rec.filePath == filePath) {
            rec.state = "SECURELY_ERASED_VERIFIED";
            rec.hmacSignature = "0000000000000000";
            rec.timestamp = getTimestamp();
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
                    log("TAMPER_ALARM", "INTEGRITY_VIOLATION", "CRITICAL", filePath + " was removed without sanctioned secure shredding!");
                    return false;
                }
            }

            std::string currentHMAC = computeKeyedHMAC(filePath);
            if (currentHMAC == rec.hmacSignature) {
                outStatus = "INTEGRITY_INTACT";
                return true;
            } else {
                outStatus = "FLAGGED_MODIFIED_DATA";
                log("TAMPER_ALARM", "INTEGRITY_VIOLATION", "CRITICAL", filePath + " payload content has been altered!");
                return false;
            }
        }
    }

    outStatus = "UNTRACKED_FILE";
    return true;
}

void AuditLogger::saveVaultToDisk(const std::string& rootDirectory) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::string vaultPath = rootDirectory;
    if (!vaultPath.empty() && vaultPath.back() != '\\' && vaultPath.back() != '/') {
        vaultPath += "\\";
    }
    vaultPath += ".forensic_parity.vault";

    std::ofstream out(vaultPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return;

    for (const auto& r : parityVault) {
        out << r.filePath << "\t" << r.fileSize << "\t" << r.hmacSignature << "\t" << r.state << "\t" << r.timestamp << "\n";
    }
    out.close();

#if defined(_WIN32)
    SetFileAttributesA(vaultPath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
#endif
    log("PARITY_VAULT", "PERSIST_TO_DRIVE", "SUCCESS", vaultPath);
}

void AuditLogger::loadVaultFromDisk(const std::string& rootDirectory) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::string vaultPath = rootDirectory;
    if (!vaultPath.empty() && vaultPath.back() != '\\' && vaultPath.back() != '/') {
        vaultPath += "\\";
    }
    vaultPath += ".forensic_parity.vault";

    std::ifstream in(vaultPath, std::ios::binary);
    if (!in.is_open()) return;

    parityVault.clear();
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::stringstream ss(line);
        ParityRecord r;
        std::getline(ss, r.filePath, '\t');
        ss >> r.fileSize;
        std::getline(ss, r.hmacSignature, '\t');
        std::getline(ss, r.hmacSignature, '\t');
        std::getline(ss, r.state, '\t');
        std::getline(ss, r.timestamp);
        if (!r.filePath.empty()) parityVault.push_back(r);
    }
    log("PARITY_VAULT", "LOAD_FROM_DRIVE", "SUCCESS", "Loaded " + std::to_string(parityVault.size()) + " records.");
}

void AuditLogger::startContinuousWatcher(const std::string& directoryToWatch, void* hwndNotify) {
    stopContinuousWatcher();
    isWatching = true;
    watchedDirectory = directoryToWatch;

    std::thread([this, directoryToWatch, hwndNotify]() {
        HANDLE hDir = CreateFileA(
            directoryToWatch.c_str(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );

        if (hDir == INVALID_HANDLE_VALUE) {
            isWatching = false;
            return;
        }

        std::vector<uint8_t> buffer(64 * 1024);
        DWORD bytesReturned = 0;

        while (isWatching) {
            if (ReadDirectoryChangesW(
                    hDir, buffer.data(), static_cast<DWORD>(buffer.size()), TRUE,
                    FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE,
                    &bytesReturned, NULL, NULL) && bytesReturned > 0) {

                DWORD offset = 0;
                do {
                    auto* fni = reinterpret_cast<FILE_NOTIFY_INFORMATION*>(&buffer[offset]);
                    std::wstring wname(fni->FileName, fni->FileNameLength / sizeof(wchar_t));
                    std::string fname(wname.begin(), wname.end());
                    
                    if (fname != ".forensic_parity.vault") {
                        std::string fullPath = directoryToWatch + "\\" + fname;

                        if (fni->Action == FILE_ACTION_REMOVED) {
                            std::string statusResult;
                            bool legitimate = verifyTamperResistance(fullPath, statusResult);
                            if (!legitimate && statusResult == "FLAGGED_UNAUTHORIZED_DELETION") {
                                auto* msgAlloc = new std::string("[CRITICAL TAMPER ALARM] Unauthorized file deletion: " + fullPath);
                                if (hwndNotify) {
                                    PostMessageA((HWND)hwndNotify, WM_APP_APPEND_LOG, (WPARAM)msgAlloc, 0);
                                    PostMessageA((HWND)hwndNotify, WM_APP_VAULT_ALERT, 0, 0);
                                }
                            }
                        } else if (fni->Action == FILE_ACTION_MODIFIED) {
                            std::string statusResult;
                            bool legitimate = verifyTamperResistance(fullPath, statusResult);
                            if (!legitimate && statusResult == "FLAGGED_MODIFIED_DATA") {
                                auto* msgAlloc = new std::string("[CRITICAL TAMPER ALARM] Unauthorized payload tampering: " + fullPath);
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
        }
        CloseHandle(hDir);
    }).detach();
}

void AuditLogger::stopContinuousWatcher() {
    isWatching = false;
}

void AuditLogger::log(const std::string& module, const std::string& action, const std::string& status, const std::string& details) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::string ts = getTimestamp();
    std::string record = ts + " | [" + module + "] | " + action + " | " + status + " | " + details;
    std::string sig = computeChecksum(record);
    if (logFile.is_open()) {
        logFile << record << " | KEYED_SIG:" << sig << "\n";
        logFile.flush();
    }
}

void AuditLogger::generateReport(const std::string& outputPath) {
    std::lock_guard<std::recursive_mutex> lock(logMutex);
    std::ifstream src("audit_trail.log", std::ios::binary);
    std::ofstream dst(outputPath, std::ios::binary);
    dst << "==============================================================================\n"
        << "      INTEGRITY AUDIT & KEYED PARITY MANIFEST REPORT                 \n"
        << "      Generated: " << getTimestamp() << "\n"
        << "==============================================================================\n\n"
        << "--- PARITY VAULT ENTRIES ---\n";
    for (const auto& p : parityVault) {
        dst << "[" << p.state << "] " << p.filePath << " (" << p.fileSize << " B) | HMAC: " << p.hmacSignature << " | " << p.timestamp << "\n";
    }
    dst << "\n--- AUDIT TRAIL RECORDS ---\n";
    if (src.is_open()) dst << src.rdbuf();
}
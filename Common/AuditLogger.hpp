#pragma once

#include <atomic>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

struct ParityRecord {
    std::string filePath;
    uint64_t    fileSize;
    std::string hmacSignature;
    std::string state;
    std::string timestamp;
};

class AuditLogger {
public:
    static AuditLogger& getInstance();
    void setSecretKey(uint64_t key);

    // Core logging — every entry is hash-chained to the previous
    void log(const std::string& module, const std::string& action,
             const std::string& status, const std::string& details);
    void generateReport(const std::string& outputPath);

    // Tamper-resistant parity vault
    std::string computeKeyedHMAC(const std::string& filePath);
    void registerParityRecord(const std::string& filePath);
    void markRecordAsErased(const std::string& filePath);
    bool verifyTamperResistance(const std::string& filePath, std::string& outStatus);

    void saveVaultToDisk(const std::string& rootDirectory);
    void loadVaultFromDisk(const std::string& rootDirectory);

    // Real-time filesystem watcher
    void startContinuousWatcher(const std::string& directoryToWatch, void* hwndNotify);
    void stopContinuousWatcher();

private:
    AuditLogger();
    ~AuditLogger();
    AuditLogger(const AuditLogger&)            = delete;
    AuditLogger& operator=(const AuditLogger&) = delete;

    std::ofstream             logFile;
    std::recursive_mutex      logMutex;
    std::vector<ParityRecord> parityVault;
    uint64_t                  secretKey;

    std::atomic<bool>         isWatching{false};
    std::string               watchedDirectory;

    // Hash chain — each log entry signs (previousEntryHash + record)
    std::string               previousEntryHash{"0000000000000000"};

    std::string computeChecksum(const std::string& input); // FNV keyed — log-line signing only
    std::string computeVaultIntegrity();                   // protects the vault file itself
    std::string getTimestamp();                            // thread-safe via localtime_s
};
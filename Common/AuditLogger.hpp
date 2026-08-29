#pragma once

#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>
#include <atomic>

struct ParityRecord {
    std::string filePath;
    uint64_t fileSize;
    std::string hmacSignature;
    std::string state;
    std::string timestamp;
};

class AuditLogger {
public:
    static AuditLogger& getInstance();
    void setSecretKey(uint64_t key);
    
    void log(const std::string& module, const std::string& action, const std::string& status, const std::string& details);
    void generateReport(const std::string& outputPath);

    std::string computeKeyedHMAC(const std::string& filePath);
    void registerParityRecord(const std::string& filePath);
    void markRecordAsErased(const std::string& filePath);
    bool verifyTamperResistance(const std::string& filePath, std::string& outStatus);
    
    void saveVaultToDisk(const std::string& rootDirectory);
    void loadVaultFromDisk(const std::string& rootDirectory);

    void startContinuousWatcher(const std::string& directoryToWatch, void* hwndNotify);
    void stopContinuousWatcher();

private:
    AuditLogger();
    ~AuditLogger();
    AuditLogger(const AuditLogger&) = delete;
    AuditLogger& operator=(const AuditLogger&) = delete;

    std::ofstream logFile;
    std::recursive_mutex logMutex;
    std::vector<ParityRecord> parityVault;
    uint64_t secretKey;

    std::atomic<bool> isWatching{false};
    std::string watchedDirectory;

    std::string computeChecksum(const std::string& input);
    std::string getTimestamp();
};
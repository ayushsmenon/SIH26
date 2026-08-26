// Common/ForensicIntegrityEngine.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

struct EvidenceHashManifest {
    std::string artifactName;
    uint64_t sizeBytes;
    std::string sha256Hex;
    std::string fastVerificationHash;
    std::string timestamp;
    bool writeBlockVerified;
};

class ForensicIntegrityEngine {
public:
    static bool calculateDualHash(const std::string& filePath, std::string& outSha256, std::string& outSecondaryHash);
    static bool calculateDualHashForBuffer(const std::vector<uint8_t>& buffer, std::string& outSha256, std::string& outSecondaryHash);
    static bool assertWriteBlockProtection(const std::string& driveOrImagePath);
    static EvidenceHashManifest createEvidenceRecord(const std::string& artifactPath);

private:
    static std::string sha256Transform(const uint8_t* data, size_t len);
    static std::string fnv1a64(const uint8_t* data, size_t len);
};
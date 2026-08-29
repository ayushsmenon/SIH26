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
    uint64_t    sizeBytes;
    std::string sha256Hex;
    std::string fastVerificationHash;
    std::string timestamp;
    bool        writeBlockVerified;
};

class ForensicIntegrityEngine {
public:
    static bool calculateDualHash(const std::string& filePath, std::string& outSha256, std::string& outSecondaryHash);
    static bool calculateDualHashForBuffer(const std::vector<uint8_t>& buffer, std::string& outSha256, std::string& outSecondaryHash);
    static bool assertWriteBlockProtection(const std::string& driveOrImagePath);
    static EvidenceHashManifest createEvidenceRecord(const std::string& artifactPath);

    // HMAC-SHA256 over a file's full content, keyed with secretKey.
    // Returns 64 lowercase hex chars. Returns "FILE_UNREADABLE" on failure.
    // Used by AuditLogger for tamper-resistant parity records.
    static std::string computeHMACSHA256(const std::string& filePath, uint64_t secretKey);

private:
    struct SHA256_CTX {
        uint32_t state[8];
        uint64_t count;
        uint8_t  buffer[64];
    };

    static void        sha256Init(SHA256_CTX* ctx);
    static void        sha256Update(SHA256_CTX* ctx, const uint8_t* data, size_t len);
    static void        sha256Final(SHA256_CTX* ctx, uint8_t hash[32]);
    static void        sha256Transform(uint32_t state[8], const uint8_t data[64]);
    static std::string fnv1a64(const uint8_t* data, size_t len,
                                uint64_t initialHash = 14695981039346656037ULL);
};
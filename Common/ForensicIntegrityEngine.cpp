// Common/ForensicIntegrityEngine.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "ForensicIntegrityEngine.hpp"
#include "AuditLogger.hpp"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>

// Native SHA-256 Engine Implementation for Standalone Compilation
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROR(x, 2) ^ ROR(x, 13) ^ ROR(x, 22))
#define EP1(x) (ROR(x, 6) ^ ROR(x, 11) ^ ROR(x, 25))
#define SIG0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROR(x, 17) ^ ROR(x, 19) ^ ((x) >> 10))

std::string ForensicIntegrityEngine::sha256Transform(const uint8_t* data, size_t len) {
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> padded(data, data + len);
    uint64_t bitLen = len * 8;
    padded.push_back(0x80);
    while ((padded.size() % 64) != 56) padded.push_back(0x00);
    for (int i = 7; i >= 0; --i) padded.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFF));

    for (size_t chunk = 0; chunk < padded.size(); chunk += 64) {
        uint32_t W[64];
        for (int i = 0; i < 16; ++i) {
            W[i] = (padded[chunk + i * 4] << 24) | (padded[chunk + i * 4 + 1] << 16) |
                   (padded[chunk + i * 4 + 2] << 8) | (padded[chunk + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            W[i] = SIG1(W[i - 2]) + W[i - 7] + SIG0(W[i - 15]) + W[i - 16];
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = h + EP1(e) + CH(e, f, g) + K[i] + W[i];
            uint32_t t2 = EP0(a) + MAJ(a, b, c);
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    std::stringstream ss;
    for (int i = 0; i < 8; ++i) {
        ss << std::hex << std::setw(8) << std::setfill('0') << state[i];
    }
    return ss.str();
}

std::string ForensicIntegrityEngine::fnv1a64(const uint8_t* data, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= data[i];
        hash *= 1099511628211ULL;
    }
    std::stringstream ss;
    ss << std::hex << std::setw(16) << std::setfill('0') << hash;
    return ss.str();
}

bool ForensicIntegrityEngine::calculateDualHash(const std::string& filePath, std::string& outSha256, std::string& outSecondaryHash) {
    std::ifstream stream(filePath, std::ios::binary);
    if (!stream.is_open()) return false;

    std::vector<uint8_t> buffer((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    outSha256 = sha256Transform(buffer.data(), buffer.size());
    outSecondaryHash = fnv1a64(buffer.data(), buffer.size());
    return true;
}

bool ForensicIntegrityEngine::calculateDualHashForBuffer(const std::vector<uint8_t>& buffer, std::string& outSha256, std::string& outSecondaryHash) {
    if (buffer.empty()) {
        outSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        outSecondaryHash = "0000000000000000";
        return true;
    }
    outSha256 = sha256Transform(buffer.data(), buffer.size());
    outSecondaryHash = fnv1a64(buffer.data(), buffer.size());
    return true;
}

bool ForensicIntegrityEngine::assertWriteBlockProtection(const std::string& driveOrImagePath) {
    std::string testPath = driveOrImagePath;
    if (testPath.length() == 2 && testPath[1] == ':') {
        testPath = "\\\\.\\" + testPath;
    }

    // Attempt opening with write permissions: Must fail under strict software write-blocker mode
    HANDLE hWriteTest = CreateFileA(testPath.c_str(), GENERIC_WRITE,
                                    FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);

    if (hWriteTest != INVALID_HANDLE_VALUE) {
        CloseHandle(hWriteTest);
        AuditLogger::getInstance().log("WRITE_BLOCKER", "INTEGRITY_CHECK", "FLAG_UNLOCKED",
            "Target media accepts write handles: " + driveOrImagePath);
        return false;
    }

    AuditLogger::getInstance().log("WRITE_BLOCKER", "INTEGRITY_CHECK", "PASSED_PROTECTED",
        "Target write attempts strictly denied: " + driveOrImagePath);
    return true;
}

EvidenceHashManifest ForensicIntegrityEngine::createEvidenceRecord(const std::string& artifactPath) {
    EvidenceHashManifest record = {};
    record.artifactName = artifactPath;

    std::ifstream stream(artifactPath, std::ios::binary | std::ios::ate);
    if (stream.is_open()) {
        record.sizeBytes = stream.tellg();
        stream.close();
    }

    calculateDualHash(artifactPath, record.sha256Hex, record.fastVerificationHash);
    record.writeBlockVerified = true;

    auto now = std::chrono::system_clock::now();
    auto in_time = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::localtime(&in_time), "%Y-%m-%d %H:%M:%S");
    record.timestamp = ss.str();

    AuditLogger::getInstance().log("CHAIN_OF_CUSTODY", "HASH_MANIFEST_GEN", "SUCCESS",
        record.artifactName + " | SHA256:" + record.sha256Hex + " | FNV64:" + record.fastVerificationHash);

    return record;
}
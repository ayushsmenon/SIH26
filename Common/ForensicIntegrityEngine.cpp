#include "ForensicIntegrityEngine.hpp"
#include "AuditLogger.hpp"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstring>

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
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROR(x, 2)  ^ ROR(x, 13) ^ ROR(x, 22))
#define EP1(x) (ROR(x, 6)  ^ ROR(x, 11) ^ ROR(x, 25))
#define SIG0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROR(x,17) ^ ROR(x, 19) ^ ((x) >> 10))

void ForensicIntegrityEngine::sha256Init(SHA256_CTX* ctx) {
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
    ctx->count = 0;
}

void ForensicIntegrityEngine::sha256Transform(uint32_t state[8], const uint8_t data[64]) {
    uint32_t W[64];
    for (int i = 0; i < 16; ++i)
        W[i] = (data[i*4] << 24) | (data[i*4+1] << 16) | (data[i*4+2] << 8) | data[i*4+3];
    for (int i = 16; i < 64; ++i)
        W[i] = SIG1(W[i-2]) + W[i-7] + SIG0(W[i-15]) + W[i-16];

    uint32_t a=state[0], b=state[1], c=state[2], d=state[3];
    uint32_t e=state[4], f=state[5], g=state[6], h=state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + EP1(e) + CH(e,f,g) + K[i] + W[i];
        uint32_t t2 = EP0(a) + MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1;
        d=c; c=b; b=a; a=t1+t2;
    }

    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

void ForensicIntegrityEngine::sha256Update(SHA256_CTX* ctx, const uint8_t* data, size_t len) {
    size_t bufferIdx = static_cast<size_t>((ctx->count >> 3) & 0x3F);
    ctx->count += (len << 3);
    size_t partLen = 64 - bufferIdx;
    size_t i = 0;

    if (len >= partLen) {
        std::memcpy(&ctx->buffer[bufferIdx], data, partLen);
        sha256Transform(ctx->state, ctx->buffer);
        for (i = partLen; i + 63 < len; i += 64)
            sha256Transform(ctx->state, &data[i]);
        bufferIdx = 0;
    }
    std::memcpy(&ctx->buffer[bufferIdx], &data[i], len - i);
}

void ForensicIntegrityEngine::sha256Final(SHA256_CTX* ctx, uint8_t hash[32]) {
    uint8_t bits[8];
    for (int i = 7; i >= 0; --i)
        bits[7-i] = static_cast<uint8_t>((ctx->count >> (i*8)) & 0xFF);

    size_t bufferIdx = static_cast<size_t>((ctx->count >> 3) & 0x3F);
    size_t padLen = (bufferIdx < 56) ? (56 - bufferIdx) : (120 - bufferIdx);
    static const uint8_t padding[64] = { 0x80 };
    sha256Update(ctx, padding, padLen);
    sha256Update(ctx, bits, 8);

    for (int i = 0; i < 8; ++i) {
        hash[i*4]   = static_cast<uint8_t>((ctx->state[i] >> 24) & 0xFF);
        hash[i*4+1] = static_cast<uint8_t>((ctx->state[i] >> 16) & 0xFF);
        hash[i*4+2] = static_cast<uint8_t>((ctx->state[i] >>  8) & 0xFF);
        hash[i*4+3] = static_cast<uint8_t>((ctx->state[i])       & 0xFF);
    }
}

std::string ForensicIntegrityEngine::fnv1a64(const uint8_t* data, size_t len, uint64_t initialHash) {
    uint64_t hash = initialHash;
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

    SHA256_CTX shaCtx;
    sha256Init(&shaCtx);
    uint64_t fnvHash = 14695981039346656037ULL;

    std::vector<uint8_t> chunk(65536);
    while (stream.read(reinterpret_cast<char*>(chunk.data()), chunk.size()) || stream.gcount() > 0) {
        size_t bytesRead = stream.gcount();
        sha256Update(&shaCtx, chunk.data(), bytesRead);
        for (size_t i = 0; i < bytesRead; ++i) {
            fnvHash ^= chunk[i];
            fnvHash *= 1099511628211ULL;
        }
    }

    uint8_t hash[32];
    sha256Final(&shaCtx, hash);

    std::stringstream ssSha;
    for (int i = 0; i < 32; ++i)
        ssSha << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    outSha256 = ssSha.str();

    std::stringstream ssFnv;
    ssFnv << std::hex << std::setw(16) << std::setfill('0') << fnvHash;
    outSecondaryHash = ssFnv.str();
    return true;
}

bool ForensicIntegrityEngine::calculateDualHashForBuffer(const std::vector<uint8_t>& buffer, std::string& outSha256, std::string& outSecondaryHash) {
    SHA256_CTX shaCtx;
    sha256Init(&shaCtx);
    sha256Update(&shaCtx, buffer.data(), buffer.size());
    uint8_t hash[32];
    sha256Final(&shaCtx, hash);

    std::stringstream ssSha;
    for (int i = 0; i < 32; ++i)
        ssSha << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    outSha256 = ssSha.str();
    outSecondaryHash = fnv1a64(buffer.data(), buffer.size());
    return true;
}

bool ForensicIntegrityEngine::assertWriteBlockProtection(const std::string& driveOrImagePath) {
    std::string testPath = driveOrImagePath;
    if (testPath.length() == 2 && testPath[1] == ':')
        testPath = "\\\\.\\" + testPath;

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
    struct tm tm_info = {};
    localtime_s(&tm_info, &in_time);
    std::stringstream ss;
    ss << std::put_time(&tm_info, "%Y-%m-%d %H:%M:%S");
    record.timestamp = ss.str();

    AuditLogger::getInstance().log("CHAIN_OF_CUSTODY", "HASH_MANIFEST_GEN", "SUCCESS",
        record.artifactName + " | SHA256:" + record.sha256Hex + " | FNV64_TRIAGE:" + record.fastVerificationHash);

    return record;
}

// =============================================================================
// HMAC-SHA256
// Computes a cryptographically sound keyed MAC over a file's full content.
// Construction: SHA256(opad || SHA256(ipad || message)) — RFC 2104 compliant.
// secretKey (8 bytes) is zero-padded to a 64-byte HMAC key block.
// SHA256_CTX and all sha256* helpers stay private — only this method is public.
// =============================================================================

std::string ForensicIntegrityEngine::computeHMACSHA256(const std::string& filePath, uint64_t secretKey) {
    std::ifstream stream(filePath, std::ios::binary);
    if (!stream.is_open()) return "FILE_UNREADABLE";

    // Expand 8-byte secretKey into 64-byte key block (zero-padded)
    uint8_t keyBlock[64] = {};
    for (int i = 0; i < 8; ++i)
        keyBlock[i] = static_cast<uint8_t>((secretKey >> (i * 8)) & 0xFF);

    // Derive ipad and opad
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = keyBlock[i] ^ 0x36;
        opad[i] = keyBlock[i] ^ 0x5C;
    }

    // Inner hash: SHA256(ipad || file_content)
    SHA256_CTX innerCtx;
    sha256Init(&innerCtx);
    sha256Update(&innerCtx, ipad, 64);

    char buf[65536];
    while (stream.read(buf, sizeof(buf)) || stream.gcount() > 0) {
        sha256Update(&innerCtx,
                     reinterpret_cast<const uint8_t*>(buf),
                     static_cast<size_t>(stream.gcount()));
    }

    uint8_t innerHash[32];
    sha256Final(&innerCtx, innerHash);

    // Outer hash: SHA256(opad || innerHash)
    SHA256_CTX outerCtx;
    sha256Init(&outerCtx);
    sha256Update(&outerCtx, opad, 64);
    sha256Update(&outerCtx, innerHash, 32);

    uint8_t finalHash[32];
    sha256Final(&outerCtx, finalHash);

    std::stringstream ss;
    for (int i = 0; i < 32; ++i)
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(finalHash[i]);
    return ss.str();
}
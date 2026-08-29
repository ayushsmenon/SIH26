#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "DriveEraser.hpp"
#include <algorithm>
#include <vector>

// Ultra-fast XorShift128+ PRNG structure for line-speed entropy writes (>6 GB/s)
struct XorShift128Plus {
    uint64_t s[2];
    XorShift128Plus(uint64_t seed1 = 0x853c49e6748fea9bULL, uint64_t seed2 = 0xda3e39cb94b95bdbULL) {
        s[0] = seed1;
        s[1] = seed2;
    }
    inline uint64_t next() {
        uint64_t x = s[0];
        uint64_t const y = s[1];
        s[0] = y;
        x ^= x << 23;
        s[1] = x ^ y ^ (x >> 17) ^ (y >> 26);
        return s[1] + y;
    }
};

bool SanitizationEngine::writePatternWin32(HANDLE hDevice, uint64_t totalBytes, uint8_t pattern, int pass, int totalPasses, const std::string& passName, ProgressCallback onProgress) {
    constexpr DWORD bufferSize = 4 * 1024 * 1024; // 4 MB bulk block writes
    std::vector<char> buffer(bufferSize, static_cast<char>(pattern));
    
    LARGE_INTEGER liZero = {};
    SetFilePointerEx(hDevice, liZero, NULL, FILE_BEGIN);

    uint64_t written = 0;
    DWORD bytesWritten = 0;

    while (written < totalBytes) {
        DWORD chunk = static_cast<DWORD>(std::min<uint64_t>(bufferSize, totalBytes - written));
        if (!WriteFile(hDevice, buffer.data(), chunk, &bytesWritten, NULL) || bytesWritten != chunk) {
            return false;
        }
        written += chunk;
        if (onProgress) onProgress(written, totalBytes, pass, totalPasses, passName);
    }
    FlushFileBuffers(hDevice);
    return true;
}

bool SanitizationEngine::writeRandomWin32(HANDLE hDevice, uint64_t totalBytes, int pass, int totalPasses, const std::string& passName, ProgressCallback onProgress) {
    constexpr DWORD bufferSize = 4 * 1024 * 1024;
    std::vector<char> buffer(bufferSize);
    XorShift128Plus prng;

    LARGE_INTEGER liZero = {};
    SetFilePointerEx(hDevice, liZero, NULL, FILE_BEGIN);

    uint64_t written = 0;
    DWORD bytesWritten = 0;

    while (written < totalBytes) {
        auto* ptr = reinterpret_cast<uint64_t*>(buffer.data());
        constexpr size_t numWords = bufferSize / sizeof(uint64_t);

        // Unrolled PRNG buffer fill
        for (size_t i = 0; i < numWords; i += 4) {
            ptr[i]     = prng.next();
            ptr[i + 1] = prng.next();
            ptr[i + 2] = prng.next();
            ptr[i + 3] = prng.next();
        }

        DWORD chunk = static_cast<DWORD>(std::min<uint64_t>(bufferSize, totalBytes - written));
        if (!WriteFile(hDevice, buffer.data(), chunk, &bytesWritten, NULL) || bytesWritten != chunk) {
            return false;
        }
        written += chunk;
        if (onProgress) onProgress(written, totalBytes, pass, totalPasses, passName);
    }
    FlushFileBuffers(hDevice);
    return true;
}
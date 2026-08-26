// DriveEraserModule/SanitizationEngine.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "DriveEraser.hpp"
#include <algorithm>
#include <random>

bool SanitizationEngine::writePatternWin32(HANDLE hDevice, uint64_t totalBytes, uint8_t pattern, int pass, int totalPasses, const std::string& passName, ProgressCallback onProgress) {
    constexpr DWORD bufferSize = 4 * 1024 * 1024;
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
    std::random_device rd;
    std::mt19937_64 gen(rd());

    LARGE_INTEGER liZero = {};
    SetFilePointerEx(hDevice, liZero, NULL, FILE_BEGIN);

    uint64_t written = 0;
    DWORD bytesWritten = 0;

    while (written < totalBytes) {
        auto* ptr = reinterpret_cast<uint64_t*>(buffer.data());
        for (size_t i = 0; i < bufferSize / sizeof(uint64_t); ++i) {
            ptr[i] = gen();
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
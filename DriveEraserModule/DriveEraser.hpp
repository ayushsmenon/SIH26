// DriveEraserModule/DriveEraser.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

struct StorageDevice {
    std::string path;
    std::string model;
    std::string serial;
    uint64_t capacityBytes;
};

using ProgressCallback = std::function<void(uint64_t written, uint64_t total, int currentPass, int totalPasses, const std::string& passName)>;

class DeviceEnumerator {
public:
    static std::vector<StorageDevice> enumerateDevices();
    static uint64_t resolveDeviceSize(const std::string& path);
};

class SanitizationEngine {
public:
    static bool writePatternWin32(HANDLE hDevice, uint64_t totalBytes, uint8_t pattern, int pass, int totalPasses, const std::string& passName, ProgressCallback onProgress);
    static bool writeRandomWin32(HANDLE hDevice, uint64_t totalBytes, int pass, int totalPasses, const std::string& passName, ProgressCallback onProgress);
};

class VerificationModule {
public:
    static bool verify(const std::string& path, uint8_t expectedByte = 0x00, size_t samplePoints = 200);
    static bool verifyRandom(const std::string& path, size_t samplePoints = 200);
};

class DriveEraser {
public:
    bool sanitize(const std::string& path, ProgressCallback onProgress = nullptr);
};

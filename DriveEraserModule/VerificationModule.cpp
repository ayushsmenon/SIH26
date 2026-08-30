#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "DriveEraser.hpp"
#include <array>
#include <vector>
#include <algorithm>
#include <windows.h>

bool VerificationModule::verify(const std::string& path, uint8_t expectedByte, size_t samplePoints) {
    std::string targetPath = path;
    if (targetPath.length() == 2 && targetPath[1] == ':') {
        targetPath = "\\\\.\\" + targetPath;
    }

    uint64_t totalBytes = DeviceEnumerator::resolveDeviceSize(path);
    if (totalBytes == 0) return false;

    HANDLE hDevice = CreateFileA(targetPath.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, 0, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) return false;

    constexpr DWORD sampleBlockSize = 4096;
    std::vector<char> buffer(sampleBlockSize);
    uint64_t step = std::max<uint64_t>(sampleBlockSize, totalBytes / samplePoints);
    DWORD bytesRead = 0;

    for (uint64_t offset = 0; offset + sampleBlockSize <= totalBytes; offset += step) {
        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(offset);
        SetFilePointerEx(hDevice, liOffset, NULL, FILE_BEGIN);

        if (!ReadFile(hDevice, buffer.data(), sampleBlockSize, &bytesRead, NULL) || bytesRead != sampleBlockSize) {
            CloseHandle(hDevice);
            return false;
        }

        for (char b : buffer) {
            if (static_cast<uint8_t>(b) != expectedByte) {
                CloseHandle(hDevice);
                return false;
            }
        }
    }
    CloseHandle(hDevice);
    return true;
}

bool VerificationModule::verifyRandom(const std::string& path, size_t samplePoints) {
    std::string targetPath = path;
    if (targetPath.length() == 2 && targetPath[1] == ':') targetPath = "\\\\.\\" + targetPath;

    uint64_t totalBytes = DeviceEnumerator::resolveDeviceSize(path);
    if (totalBytes == 0) return false;

    HANDLE hDevice = CreateFileA(targetPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hDevice == INVALID_HANDLE_VALUE) return false;

    constexpr DWORD sampleBlockSize = 4096;
    std::vector<char> buffer(sampleBlockSize);
    uint64_t step = std::max<uint64_t>(sampleBlockSize, totalBytes / samplePoints);
    DWORD bytesRead = 0;

    for (uint64_t offset = 0; offset + sampleBlockSize <= totalBytes; offset += step) {
        LARGE_INTEGER liOffset;
        liOffset.QuadPart = static_cast<LONGLONG>(offset);
        SetFilePointerEx(hDevice, liOffset, NULL, FILE_BEGIN);

        if (!ReadFile(hDevice, buffer.data(), sampleBlockSize, &bytesRead, NULL) || bytesRead != sampleBlockSize) {
            CloseHandle(hDevice);
            return false;
        }

        bool allZero = true;
        bool allFF = true;
        for (char b : buffer) {
            if (b != 0x00) allZero = false;
            if (static_cast<uint8_t>(b) != 0xFF) allFF = false;
        }
        
        if (allZero || allFF) {
            CloseHandle(hDevice);
            return false; 
        }
    }
    CloseHandle(hDevice);
    return true;
}
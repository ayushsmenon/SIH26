// DriveEraserModule/VerificationModule.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "DriveEraser.hpp"
#include <array>
#include <algorithm>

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
    std::array<char, sampleBlockSize> buffer;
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
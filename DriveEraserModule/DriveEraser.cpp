// DriveEraserModule/DriveEraser.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "DriveEraser.hpp"
#include "HardwareSanitizationEngine.hpp"
#include "AuditLogger.hpp"

#if defined(_WIN32)
#include <winioctl.h>
#endif

bool DriveEraser::sanitize(const std::string& path, ProgressCallback onProgress) {
    uint64_t totalBytes = DeviceEnumerator::resolveDeviceSize(path);
    if (totalBytes == 0) {
        AuditLogger::getInstance().log("DriveEraser", "ValidateTarget", "FAILED", "Size 0: " + path);
        return false;
    }

    std::string rawDevPath = path;
    if (rawDevPath.length() == 2 && rawDevPath[1] == ':') {
        rawDevPath = "\\\\.\\" + rawDevPath;
    }

    if (rawDevPath.rfind("\\\\.\\PhysicalDrive", 0) == 0) {
        DriveGeometryInfo geo = HardwareSanitizationEngine::inspectDriveGeometry(rawDevPath);
        if (geo.hasHPA) {
            HardwareSanitizationEngine::removeHPALimits(rawDevPath, geo.nativeMaxSectors);
        }
        HardwareSanitizationEngine::executeNVMeSanitize(rawDevPath, HardwareSanitizeMethod::NVME_CRYPTO_ERASE);
        HardwareSanitizationEngine::executeTrimDeallocate(rawDevPath, totalBytes);
    }

    HANDLE hDevice = CreateFileA(rawDevPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, NULL);

    if (hDevice == INVALID_HANDLE_VALUE) {
        AuditLogger::getInstance().log("DriveEraser", "OpenDevice", "FAILED", "Access denied: " + rawDevPath);
        return false;
    }

    DWORD junk = 0;
    DeviceIoControl(hDevice, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &junk, NULL);
    DeviceIoControl(hDevice, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &junk, NULL);

    constexpr int totalPasses = 4;
    bool p1 = SanitizationEngine::writePatternWin32(hDevice, totalBytes, 0x00, 1, totalPasses, "DoD Zero Overwrite (0x00)", onProgress);
    bool p2 = p1 && SanitizationEngine::writePatternWin32(hDevice, totalBytes, 0xFF, 2, totalPasses, "DoD Complement Fill (0xFF)", onProgress);
    bool p3 = p2 && SanitizationEngine::writeRandomWin32(hDevice, totalBytes, 3, totalPasses, "PRNG Entropy Overwrite", onProgress);
    bool p4 = p3 && SanitizationEngine::writePatternWin32(hDevice, totalBytes, 0x00, 4, totalPasses, "NIST Final Zero Purge", onProgress);

    DeviceIoControl(hDevice, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0, &junk, NULL);
    CloseHandle(hDevice);

    if (!p4) {
        AuditLogger::getInstance().log("DriveEraser", "SanitizationPipeline", "FAILED", "Write pass error: " + path);
        return false;
    }

    bool verified = VerificationModule::verify(path, 0x00, 200);
    AuditLogger::getInstance().log("DriveEraser", "SanitizeAndVerify", verified ? "SUCCESS" : "FAILED", path);
    return verified;
}
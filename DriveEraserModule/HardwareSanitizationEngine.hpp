// DriveEraserModule/HardwareSanitizationEngine.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#include <string>

#define ATA_CMD_IDENTIFY_DEVICE         0xEC
#define ATA_CMD_READ_NATIVE_MAX         0xF8
#define ATA_CMD_SET_MAX_ADDRESS         0xF9
#define ATA_CMD_SECURITY_ERASE_PREPARE  0xF3
#define ATA_CMD_SECURITY_ERASE_UNIT     0xF4

enum class HardwareSanitizeMethod {
    NVME_CRYPTO_ERASE,
    NVME_BLOCK_ERASE,
    ATA_ENHANCED_SECURE_ERASE,
    ATA_STANDARD_SECURE_ERASE,
    NVME_TRIM_DEALLOCATE_ALL
};

struct DriveGeometryInfo {
    uint64_t userAccessibleSectors;
    uint64_t nativeMaxSectors;
    bool hasHPA;
    bool hasDCO;
    bool securitySupported;
    bool securityLocked;
};

class HardwareSanitizationEngine {
public:
    static DriveGeometryInfo inspectDriveGeometry(const std::string& physicalDrivePath);
    static bool removeHPALimits(const std::string& physicalDrivePath, uint64_t nativeMaxSectors);
    static bool executeATASecureErase(const std::string& physicalDrivePath, bool enhanced);
    static bool executeNVMeSanitize(const std::string& physicalDrivePath, HardwareSanitizeMethod method);
    static bool executeTrimDeallocate(const std::string& volumeOrDrivePath, uint64_t totalBytes);
    static bool pollSanitizeStatus(const std::string& physicalDrivePath);

private:
    static HANDLE getExclusiveDriveHandle(const std::string& path);
};
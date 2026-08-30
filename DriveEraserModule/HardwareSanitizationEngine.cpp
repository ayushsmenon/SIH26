#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "HardwareSanitizationEngine.hpp"
#include "AuditLogger.hpp"
#include <ntddscsi.h>
#include <vector>
#include <iostream>
#include <thread>
#include <chrono>

#pragma pack(push, 1)
typedef struct _ATA_PASS_THROUGH_EX_WITH_BUFFERS {
    ATA_PASS_THROUGH_EX Apt;
    ULONG Filler;
    UCHAR DataBuffer[512];
} ATA_PASS_THROUGH_EX_WITH_BUFFERS;
#pragma pack(pop)

HANDLE HardwareSanitizationEngine::getExclusiveDriveHandle(const std::string& path) {
    return CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
}

DriveGeometryInfo HardwareSanitizationEngine::inspectDriveGeometry(const std::string& physicalDrivePath) {
    DriveGeometryInfo info = {0, 0, false, false, false, false};
    HANDLE hDrive = getExclusiveDriveHandle(physicalDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) {
        AuditLogger::getInstance().log("HW_ENGINE", "GEOMETRY_INSPECT", "FAILED", "Access denied: " + physicalDrivePath);
        return info;
    }

    ATA_PASS_THROUGH_EX_WITH_BUFFERS cmdBuffer = {};
    cmdBuffer.Apt.Length = sizeof(ATA_PASS_THROUGH_EX);
    cmdBuffer.Apt.AtaFlags = ATA_FLAGS_DATA_IN | ATA_FLAGS_DRDY_REQUIRED;
    cmdBuffer.Apt.DataTransferLength = 512;
    cmdBuffer.Apt.TimeOutValue = 10;
    cmdBuffer.Apt.DataBufferOffset = offsetof(ATA_PASS_THROUGH_EX_WITH_BUFFERS, DataBuffer);
    cmdBuffer.Apt.CurrentTaskFile[6] = ATA_CMD_IDENTIFY_DEVICE;

    DWORD bytesReturned = 0;
    if (DeviceIoControl(hDrive, IOCTL_ATA_PASS_THROUGH, &cmdBuffer, sizeof(cmdBuffer),
                        &cmdBuffer, sizeof(cmdBuffer), &bytesReturned, NULL)) {
        
        uint16_t* words = reinterpret_cast<uint16_t*>(cmdBuffer.DataBuffer);
        
        uint64_t userLba28 = *reinterpret_cast<uint32_t*>(&words[60]);
        uint64_t userLba48 = *reinterpret_cast<uint64_t*>(&words[100]);
        info.userAccessibleSectors = (userLba48 > 0) ? userLba48 : userLba28;

        uint16_t securityStatus = words[128];
        info.securitySupported = (securityStatus & 0x0001) != 0;
        info.securityLocked = (securityStatus & 0x0004) != 0;
    }

    memset(&cmdBuffer, 0, sizeof(cmdBuffer));
    cmdBuffer.Apt.Length = sizeof(ATA_PASS_THROUGH_EX);
    cmdBuffer.Apt.AtaFlags = ATA_FLAGS_DRDY_REQUIRED;
    cmdBuffer.Apt.TimeOutValue = 10;
    cmdBuffer.Apt.CurrentTaskFile[6] = ATA_CMD_READ_NATIVE_MAX;

    if (DeviceIoControl(hDrive, IOCTL_ATA_PASS_THROUGH, &cmdBuffer, sizeof(cmdBuffer),
                        &cmdBuffer, sizeof(cmdBuffer), &bytesReturned, NULL)) {
        
        uint32_t lbaLow = cmdBuffer.Apt.CurrentTaskFile[3];
        uint32_t lbaMid = cmdBuffer.Apt.CurrentTaskFile[4];
        uint32_t lbaHigh = cmdBuffer.Apt.CurrentTaskFile[5];
        uint32_t head = cmdBuffer.Apt.CurrentTaskFile[2] & 0x0F;
        info.nativeMaxSectors = (head << 24) | (lbaHigh << 16) | (lbaMid << 8) | lbaLow;

        if (info.nativeMaxSectors > info.userAccessibleSectors && info.userAccessibleSectors > 0) {
            info.hasHPA = true;
            AuditLogger::getInstance().log("HW_ENGINE", "HPA_DETECTED", "WARNING", 
                "Hidden sectors detected: " + std::to_string(info.nativeMaxSectors - info.userAccessibleSectors));
        }
    }

    CloseHandle(hDrive);
    return info;
}

bool HardwareSanitizationEngine::removeHPALimits(const std::string& physicalDrivePath, uint64_t nativeMaxSectors) {
    HANDLE hDrive = getExclusiveDriveHandle(physicalDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) return false;

    ATA_PASS_THROUGH_EX_WITH_BUFFERS cmdBuffer = {};
    cmdBuffer.Apt.Length = sizeof(ATA_PASS_THROUGH_EX);
    cmdBuffer.Apt.AtaFlags = ATA_FLAGS_DRDY_REQUIRED;
    cmdBuffer.Apt.TimeOutValue = 10;
    cmdBuffer.Apt.CurrentTaskFile[0] = 0x00;
    cmdBuffer.Apt.CurrentTaskFile[1] = 0x00;
    cmdBuffer.Apt.CurrentTaskFile[2] = (nativeMaxSectors >> 24) & 0x0F;
    cmdBuffer.Apt.CurrentTaskFile[3] = nativeMaxSectors & 0xFF;
    cmdBuffer.Apt.CurrentTaskFile[4] = (nativeMaxSectors >> 8) & 0xFF;
    cmdBuffer.Apt.CurrentTaskFile[5] = (nativeMaxSectors >> 16) & 0xFF;
    cmdBuffer.Apt.CurrentTaskFile[6] = ATA_CMD_SET_MAX_ADDRESS;

    DWORD bytesReturned = 0;
    bool ok = DeviceIoControl(hDrive, IOCTL_ATA_PASS_THROUGH, &cmdBuffer, sizeof(cmdBuffer),
                              &cmdBuffer, sizeof(cmdBuffer), &bytesReturned, NULL);
    CloseHandle(hDrive);

    AuditLogger::getInstance().log("HW_ENGINE", "HPA_UNMASK", ok ? "SUCCESS" : "FAILED", physicalDrivePath);
    return ok;
}

bool HardwareSanitizationEngine::executeTrimDeallocate(const std::string& volumeOrDrivePath, uint64_t totalBytes) {
    HANDLE hDrive = getExclusiveDriveHandle(volumeOrDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) return false;

    DEVICE_MANAGE_DATA_SET_ATTRIBUTES dsmAttrs = {};
    dsmAttrs.Size = sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES);
    dsmAttrs.Action = DeviceDsmAction_Trim;
    dsmAttrs.DataSetRangesOffset = sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES);
    dsmAttrs.DataSetRangesLength = sizeof(DEVICE_DATA_SET_RANGE);

    DEVICE_DATA_SET_RANGE range = {};
    range.StartingOffset = 0;
    range.LengthInBytes = totalBytes;

    std::vector<uint8_t> buffer(sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) + sizeof(DEVICE_DATA_SET_RANGE));
    memcpy(buffer.data(), &dsmAttrs, sizeof(dsmAttrs));
    memcpy(buffer.data() + sizeof(dsmAttrs), &range, sizeof(range));

    DWORD bytesReturned = 0;
    bool ok = DeviceIoControl(hDrive, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
                              buffer.data(), static_cast<DWORD>(buffer.size()),
                              NULL, 0, &bytesReturned, NULL);

    CloseHandle(hDrive);
    AuditLogger::getInstance().log("HW_ENGINE", "TRIM_DEALLOCATE_ALL", ok ? "SUCCESS" : "FAILED", volumeOrDrivePath);
    return ok;
}

bool HardwareSanitizationEngine::executeNVMeSanitize(const std::string& physicalDrivePath, HardwareSanitizeMethod method) {
    HANDLE hDrive = getExclusiveDriveHandle(physicalDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) return false;

    constexpr size_t nvmeCmdSize = 64;
    const size_t totalBufferSize = sizeof(STORAGE_PROTOCOL_COMMAND) + nvmeCmdSize;
    std::vector<uint8_t> buffer(totalBufferSize, 0);

    PSTORAGE_PROTOCOL_COMMAND pCmd = reinterpret_cast<PSTORAGE_PROTOCOL_COMMAND>(buffer.data());
    pCmd->Version = STORAGE_PROTOCOL_STRUCTURE_VERSION;
    pCmd->Length = sizeof(STORAGE_PROTOCOL_COMMAND);
    pCmd->ProtocolType = ProtocolTypeNvme;
    pCmd->Flags = STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST;
    pCmd->CommandLength = static_cast<ULONG>(nvmeCmdSize);
    pCmd->TimeOutValue = 300;

    uint8_t* nvmeCmd = pCmd->Command;
    nvmeCmd[0] = 0x84; // NVMe Sanitize Admin Command Opcode

    if (method == HardwareSanitizeMethod::NVME_CRYPTO_ERASE) {
        nvmeCmd[4] = 0x04; // Crypto Erase action
    } else {
        nvmeCmd[4] = 0x02; // Block Erase action
    }

    DWORD bytesReturned = 0;
    bool ok = DeviceIoControl(hDrive, IOCTL_STORAGE_PROTOCOL_COMMAND,
                              pCmd, static_cast<DWORD>(totalBufferSize),
                              pCmd, static_cast<DWORD>(totalBufferSize),
                              &bytesReturned, NULL);

    CloseHandle(hDrive);
    AuditLogger::getInstance().log("HW_ENGINE", "NVME_HARDWARE_SANITIZE", ok ? "SUCCESS" : "FAILED", physicalDrivePath);
    return ok;
}

bool HardwareSanitizationEngine::executeATASecureErase(const std::string& physicalDrivePath, bool enhanced) {
    HANDLE hDrive = getExclusiveDriveHandle(physicalDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) return false;

    ATA_PASS_THROUGH_EX_WITH_BUFFERS prepCmd = {};
    prepCmd.Apt.Length = sizeof(ATA_PASS_THROUGH_EX);
    prepCmd.Apt.AtaFlags = ATA_FLAGS_DRDY_REQUIRED;
    prepCmd.Apt.TimeOutValue = 10;
    prepCmd.Apt.CurrentTaskFile[6] = ATA_CMD_SECURITY_ERASE_PREPARE;

    DWORD bytesReturned = 0;
    if (!DeviceIoControl(hDrive, IOCTL_ATA_PASS_THROUGH, &prepCmd, sizeof(prepCmd),
                         &prepCmd, sizeof(prepCmd), &bytesReturned, NULL)) {
        CloseHandle(hDrive);
        AuditLogger::getInstance().log("HW_ENGINE", "ATA_ERASE_PREPARE", "FAILED", physicalDrivePath);
        return false;
    }

    ATA_PASS_THROUGH_EX_WITH_BUFFERS eraseCmd = {};
    eraseCmd.Apt.Length = sizeof(ATA_PASS_THROUGH_EX);
    eraseCmd.Apt.AtaFlags = ATA_FLAGS_DATA_OUT | ATA_FLAGS_DRDY_REQUIRED;
    eraseCmd.Apt.DataTransferLength = 512;
    eraseCmd.Apt.TimeOutValue = 3600;
    eraseCmd.Apt.DataBufferOffset = offsetof(ATA_PASS_THROUGH_EX_WITH_BUFFERS, DataBuffer);
    eraseCmd.Apt.CurrentTaskFile[6] = ATA_CMD_SECURITY_ERASE_UNIT;

    eraseCmd.DataBuffer[0] = enhanced ? 0x01 : 0x00;
    const char* defaultPassword = "password";
    memcpy(&eraseCmd.DataBuffer[2], defaultPassword, strlen(defaultPassword));

    bool ok = DeviceIoControl(hDrive, IOCTL_ATA_PASS_THROUGH, &eraseCmd, sizeof(eraseCmd),
                              &eraseCmd, sizeof(eraseCmd), &bytesReturned, NULL);

    CloseHandle(hDrive);
    AuditLogger::getInstance().log("HW_ENGINE", enhanced ? "ATA_ENHANCED_ERASE" : "ATA_STANDARD_ERASE",
                                   ok ? "SUCCESS" : "FAILED", physicalDrivePath);
    return ok;
}

bool HardwareSanitizationEngine::pollSanitizeStatus(const std::string& physicalDrivePath) {
    HANDLE hDrive = getExclusiveDriveHandle(physicalDrivePath);
    if (hDrive == INVALID_HANDLE_VALUE) return false;

    bool isComplete = false;
    bool isSuccess = false;
    int maxRetries = 1800; // Allow up to 30 minutes for slow block erases
    int currentTry = 0;

    constexpr size_t nvmeCmdSize = 64; 
    constexpr size_t logPageSize = 20; 
    const size_t totalBufferSize = sizeof(STORAGE_PROTOCOL_COMMAND) + nvmeCmdSize + logPageSize;

    std::vector<uint8_t> buffer(totalBufferSize, 0);

    while (!isComplete && currentTry < maxRetries) {
        std::fill(buffer.begin(), buffer.end(), 0);

        PSTORAGE_PROTOCOL_COMMAND pCmd = reinterpret_cast<PSTORAGE_PROTOCOL_COMMAND>(buffer.data());
        pCmd->Version = STORAGE_PROTOCOL_STRUCTURE_VERSION;
        pCmd->Length = sizeof(STORAGE_PROTOCOL_COMMAND);
        pCmd->ProtocolType = ProtocolTypeNvme;
        pCmd->Flags = STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST;
        pCmd->CommandLength = static_cast<ULONG>(nvmeCmdSize);
        pCmd->DataFromDeviceTransferLength = static_cast<ULONG>(logPageSize);
        pCmd->TimeOutValue = 10;
        pCmd->DataFromDeviceBufferOffset = sizeof(STORAGE_PROTOCOL_COMMAND) + nvmeCmdSize;

        uint8_t* nvmeCmd = pCmd->Command;
        nvmeCmd[0] = 0x02; // Get Log Page Opcode
        nvmeCmd[40] = 0x81; // Log Page Identifier (LID) 0x81 = Sanitize Status
        nvmeCmd[42] = 0x04; // Number of Dwords (NUMD)

        DWORD bytesReturned = 0;
        bool ok = DeviceIoControl(hDrive, IOCTL_STORAGE_PROTOCOL_COMMAND,
                                  pCmd, static_cast<DWORD>(totalBufferSize),
                                  pCmd, static_cast<DWORD>(totalBufferSize),
                                  &bytesReturned, NULL);

        if (!ok) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            currentTry++;
            continue;
        }

        uint8_t* logData = buffer.data() + pCmd->DataFromDeviceBufferOffset;
        uint16_t sstat = *reinterpret_cast<uint16_t*>(&logData[2]);
        uint8_t statusVal = sstat & 0x07; 

        if (statusVal == 0x01 || statusVal == 0x04) {
            isComplete = true;
            isSuccess = true;
            break;
        } else if (statusVal == 0x03) {
            isComplete = true;
            isSuccess = false;
            break;
        }

        std::this_thread::sleep_for(std::chrono::seconds(1));
        currentTry++;
    }

    CloseHandle(hDrive);
    return isSuccess;
}
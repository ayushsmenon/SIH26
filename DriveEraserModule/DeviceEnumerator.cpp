// DriveEraserModule/DeviceEnumerator.cpp
#include "DriveEraser.hpp"
#include <filesystem>
#include <fstream>
#include <algorithm>

#if defined(_WIN32)
#include <windows.h>
#include <winioctl.h>
#endif

std::vector<StorageDevice> DeviceEnumerator::enumerateDevices() {
    std::vector<StorageDevice> devices;

#if defined(_WIN32)
    char sysDriveBuffer[MAX_PATH] = {0};
    GetEnvironmentVariableA("SystemDrive", sysDriveBuffer, MAX_PATH);
    std::string systemDrive = (sysDriveBuffer[0] != '\0') ? sysDriveBuffer : "C:";

    int osPhysicalDriveNumber = -1;
    std::string sysVolPath = "\\\\.\\" + systemDrive;
    HANDLE hVol = CreateFileA(sysVolPath.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, 0, NULL);
    if (hVol != INVALID_HANDLE_VALUE) {
        STORAGE_DEVICE_NUMBER sdn;
        DWORD bytesReturned = 0;
        if (DeviceIoControl(hVol, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0,
                            &sdn, sizeof(sdn), &bytesReturned, NULL)) {
            osPhysicalDriveNumber = static_cast<int>(sdn.DeviceNumber);
        }
        CloseHandle(hVol);
    }

    DWORD driveMask = GetLogicalDrives();
    for (char letter = 'A'; letter <= 'Z'; ++letter) {
        if (driveMask & (1 << (letter - 'A'))) {
            std::string root = std::string(1, letter) + ":";
            if (root == systemDrive) continue;

            UINT driveType = GetDriveTypeA((root + "\\").c_str());
            if (driveType == DRIVE_FIXED || driveType == DRIVE_REMOVABLE || driveType == DRIVE_CDROM) {
                std::string typeStr = (driveType == DRIVE_REMOVABLE) ? "Removable USB" : "Secondary Volume";
                uint64_t capacity = resolveDeviceSize(root);
                devices.push_back({root, typeStr, "VOL_" + root, capacity});
            }
        }
    }

    for (int i = 0; i < 16; ++i) {
        if (i == osPhysicalDriveNumber) continue;

        std::string devPath = "\\\\.\\PhysicalDrive" + std::to_string(i);
        uint64_t capacity = resolveDeviceSize(devPath);
        if (capacity > 0) {
            devices.push_back({devPath, "Physical Raw Disk", "DRV_" + std::to_string(i), capacity});
        }
    }
#endif

    return devices;
}

uint64_t DeviceEnumerator::resolveDeviceSize(const std::string& path) {
#if defined(_WIN32)
    std::string targetPath = path;
    if (targetPath.length() == 2 && targetPath[1] == ':') {
        ULARGE_INTEGER freeBytes, totalBytes, totalFree;
        std::string root = targetPath + "\\";
        if (GetDiskFreeSpaceExA(root.c_str(), &freeBytes, &totalBytes, &totalFree)) {
            return totalBytes.QuadPart;
        }
        targetPath = "\\\\.\\" + targetPath;
    }

    if (targetPath.rfind("\\\\.\\", 0) == 0) {
        HANDLE hDevice = CreateFileA(targetPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     NULL, OPEN_EXISTING, 0, NULL);
        if (hDevice != INVALID_HANDLE_VALUE) {
            GET_LENGTH_INFORMATION lengthInfo = {};
            DWORD bytesReturned = 0;
            if (DeviceIoControl(hDevice, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0,
                                &lengthInfo, sizeof(lengthInfo), &bytesReturned, NULL)) {
                CloseHandle(hDevice);
                return static_cast<uint64_t>(lengthInfo.Length.QuadPart);
            }

            DISK_GEOMETRY_EX diskGeometry = {};
            if (DeviceIoControl(hDevice, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0,
                                &diskGeometry, sizeof(diskGeometry), &bytesReturned, NULL)) {
                CloseHandle(hDevice);
                return static_cast<uint64_t>(diskGeometry.DiskSize.QuadPart);
            }
            CloseHandle(hDevice);
        }
    }
#endif
    std::error_code ec;
    uintmax_t size = std::filesystem::file_size(path, ec);
    return ec ? 0 : size;
}
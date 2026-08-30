#pragma once
#include <vector>
#include <string>
#include <cstdint>

struct StorageDevice {
    std::string path;
    std::string type;
    std::string name;
    uint64_t capacity;
};

class DeviceEnumerator {
public:
    static std::vector<StorageDevice> enumerateDevices();
    static uint64_t resolveDeviceSize(const std::string& path);
    static std::vector<std::string> enumeratePhysicalDrives();
    static uint64_t getDriveCapacity(const std::string& path);
};
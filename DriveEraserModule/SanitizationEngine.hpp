#pragma once
#include <windows.h>
#include <functional>
#include <string>
#include <cstdint>

class SanitizationEngine {
public:
    static bool writePatternWin32(HANDLE hDevice, uint64_t totalBytes, uint8_t byteVal, int pass, int totalPasses, const std::string& label, std::function<void(int)> progressCallback);
    static bool writeRandomWin32(HANDLE hDevice, uint64_t totalBytes, int pass, int totalPasses, const std::string& label, std::function<void(int)> progressCallback);
};
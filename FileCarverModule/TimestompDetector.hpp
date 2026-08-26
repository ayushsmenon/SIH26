// FileCarverModule/TimestompDetector.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

struct TimestompAnomaly {
    std::string filePath;
    std::string detectionReason;
    std::string siModifiedTime;
    std::string fnModifiedTime;
    bool isTampered;
};

class TimestompDetector {
public:
    static TimestompAnomaly analyzeFile(const std::string& filePath);
    static std::vector<TimestompAnomaly> scanDirectory(const std::string& dirPath);

private:
    static std::string fileTimeToString(const FILETIME& ft);
};
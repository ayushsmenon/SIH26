// FileEraserModule/SlackSpaceScrubber.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#include <string>
#include <vector>

struct SlackScrubResult {
    std::string filePath;
    uint64_t logicalSize;
    uint64_t clusterSlackBytes;
    bool success;
};

class SlackSpaceScrubber {
public:
    static SlackScrubResult scrubFileSlack(const std::string& filePath);
    static std::vector<SlackScrubResult> scrubDirectorySlack(const std::string& dirPath);

private:
    static uint32_t getClusterSize(const std::string& filePath);
};
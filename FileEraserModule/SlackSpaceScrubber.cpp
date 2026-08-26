// FileEraserModule/SlackSpaceScrubber.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "SlackSpaceScrubber.hpp"
#include "AuditLogger.hpp"
#include <filesystem>
#include <fstream>
#include <vector>

uint32_t SlackSpaceScrubber::getClusterSize(const std::string& filePath) {
    std::string root = filePath.substr(0, 3); // e.g. "C:\\" or "D:\\"
    DWORD sectorsPerCluster = 0, bytesPerSector = 0, numberOfFreeClusters = 0, totalNumberOfClusters = 0;
    if (GetDiskFreeSpaceA(root.c_str(), &sectorsPerCluster, &bytesPerSector, &numberOfFreeClusters, &totalNumberOfClusters)) {
        return sectorsPerCluster * bytesPerSector;
    }
    return 4096; // Fallback standard cluster size
}

SlackScrubResult SlackSpaceScrubber::scrubFileSlack(const std::string& filePath) {
    SlackScrubResult result = {filePath, 0, 0, false};
    std::error_code ec;
    uint64_t fileSize = std::filesystem::file_size(filePath, ec);
    if (ec) return result;

    result.logicalSize = fileSize;
    uint32_t clusterSize = getClusterSize(filePath);
    uint32_t remainder = static_cast<uint32_t>(fileSize % clusterSize);

    if (remainder == 0) {
        // File ends exactly on cluster boundary; no slack space exists
        result.success = true;
        result.clusterSlackBytes = 0;
        return result;
    }

    uint32_t slackBytes = clusterSize - remainder;
    result.clusterSlackBytes = slackBytes;

    HANDLE hFile = CreateFileA(filePath.c_str(), GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        AuditLogger::getInstance().log("SLACK_SCRUBBER", "OPEN_FILE", "FAILED", filePath);
        return result;
    }

    // Move file pointer to logical EOF
    LARGE_INTEGER liEof;
    liEof.QuadPart = static_cast<LONGLONG>(fileSize);
    SetFilePointerEx(hFile, liEof, NULL, FILE_BEGIN);

    // Overwrite slack space with zeros
    std::vector<char> zeroBuffer(slackBytes, 0x00);
    DWORD bytesWritten = 0;
    bool writeOk = WriteFile(hFile, zeroBuffer.data(), slackBytes, &bytesWritten, NULL) && (bytesWritten == slackBytes);

    // Reset logical EOF back to original size so active file payload is preserved
    SetFilePointerEx(hFile, liEof, NULL, FILE_BEGIN);
    SetEndOfFile(hFile);
    CloseHandle(hFile);

    result.success = writeOk;
    AuditLogger::getInstance().log("SLACK_SCRUBBER", "PURGE_SLACK", writeOk ? "SUCCESS" : "FAILED",
        filePath + " (Scrubbed: " + std::to_string(slackBytes) + " B)");

    return result;
}

std::vector<SlackScrubResult> SlackSpaceScrubber::scrubDirectorySlack(const std::string& dirPath) {
    std::vector<SlackScrubResult> results;
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dirPath, ec)) {
        if (entry.is_regular_file(ec)) {
            results.push_back(scrubFileSlack(entry.path().string()));
        }
    }
    return results;
}
// FileEraserModule/FileEraser.cpp
#include "FileEraser.hpp"
#include "AuditLogger.hpp"

bool FileEraser::eraseFile(const fs::path& filePath, int passes) {
    if (!fs::exists(filePath) || !fs::is_regular_file(filePath)) return false;
    std::string pathStr = filePath.string();

    if (!FileShredder::shred(filePath, passes)) {
        AuditLogger::getInstance().log("FileEraser", "Shred", "FAILED", pathStr);
        return false;
    }
    MetadataCleanser::cleanseAndReallocate(filePath);
    AuditLogger::getInstance().log("FileEraser", "ShredAndCleanseMetadata", "SUCCESS", pathStr);
    return true;
}

bool FileEraser::eraseDirectory(const fs::path& dirPath, int passes) {
    if (!fs::exists(dirPath) || !fs::is_directory(dirPath)) return false;
    bool ok = BatchProcessor::processDirectory(dirPath, passes);
    AuditLogger::getInstance().log("FileEraser", "BatchDirectoryPurge", ok ? "SUCCESS" : "FAILED", dirPath.string());
    return ok;
}
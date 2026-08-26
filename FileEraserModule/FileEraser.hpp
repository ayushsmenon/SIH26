// FileEraserModule/FileEraser.hpp
#pragma once

#include <filesystem>
#include <string>

namespace fs = std::filesystem;

class FileShredder {
public:
    static bool shred(const fs::path& filePath, int passes);
};

class MetadataCleanser {
public:
    static void cleanseAndReallocate(const fs::path& filePath);
};

class BatchProcessor {
public:
    static bool processDirectory(const fs::path& dirPath, int passes);
};

class FileEraser {
public:
    bool eraseFile(const fs::path& filePath, int passes = 3);
    bool eraseDirectory(const fs::path& dirPath, int passes = 3);
};
// FileEraserModule/BatchProcessor.cpp
#include "FileEraser.hpp"

bool BatchProcessor::processDirectory(const fs::path& dirPath, int passes) {
    FileEraser eraser;
    for (const auto& entry : fs::recursive_directory_iterator(dirPath)) {
        if (fs::is_regular_file(entry)) {
            eraser.eraseFile(entry.path(), passes);
        }
    }
    std::error_code ec;
    return fs::remove_all(dirPath, ec) > 0;
}
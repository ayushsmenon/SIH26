// FileEraserModule/MetadataCleanser.cpp
#include "FileEraser.hpp"
#include <random>

void MetadataCleanser::cleanseAndReallocate(const fs::path& filePath) {
    std::error_code ec;
    fs::last_write_time(filePath, fs::file_time_type::min(), ec);

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis('a', 'z');
    std::string randName;
    for (int i = 0; i < 16; ++i) randName += static_cast<char>(dis(gen));

    fs::path scrambledPath = filePath.parent_path() / (randName + ".tmp");
    fs::rename(filePath, scrambledPath, ec);
    fs::resize_file(scrambledPath, 0, ec);
    fs::remove(scrambledPath, ec);
}
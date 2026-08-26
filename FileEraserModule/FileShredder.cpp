// FileEraserModule/FileShredder.cpp
#include "FileEraser.hpp"
#include <fstream>
#include <random>
#include <vector>

bool FileShredder::shred(const fs::path& filePath, int passes) {
    uintmax_t fileSize = fs::file_size(filePath);
    std::fstream stream(filePath, std::ios::in | std::ios::out | std::ios::binary);
    if (!stream.is_open()) return false;

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 255);
    std::vector<char> buffer(65536);

    for (int p = 0; p < passes; ++p) {
        stream.seekp(0, std::ios::beg);
        uintmax_t written = 0;
        char fillByte = (p == passes - 1) ? 0x00 : static_cast<char>(dis(gen));
        std::fill(buffer.begin(), buffer.end(), fillByte);

        while (written < fileSize) {
            size_t toWrite = static_cast<size_t>(std::min<uintmax_t>(buffer.size(), fileSize - written));
            stream.write(buffer.data(), toWrite);
            written += toWrite;
        }
        stream.flush();
    }
    return true;
}
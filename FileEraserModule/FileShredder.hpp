#pragma once
#include <string>

class FileShredder {
public:
    static bool overwriteFile(const std::string& filePath, int passes);
};
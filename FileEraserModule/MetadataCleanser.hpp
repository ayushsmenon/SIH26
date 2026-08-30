#pragma once
#include <string>

class MetadataCleanser {
public:
    static bool sanitizeMetadata(const std::string& filePath);
};
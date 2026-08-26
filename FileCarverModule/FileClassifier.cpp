// FileCarverModule/FileClassifier.cpp
#include "FileCarver.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>

double FileClassifier::calculateEntropy(const std::vector<uint8_t>& data) {
    if (data.empty()) return 0.0;
    std::vector<size_t> frequencies(256, 0);
    for (uint8_t byte : data) frequencies[byte]++;

    double entropy = 0.0;
    for (size_t count : frequencies) {
        if (count > 0) {
            double p = static_cast<double>(count) / data.size();
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

bool FileClassifier::validateInternalStructure(const std::string& ext, const std::vector<uint8_t>& data) {
    if (ext == "sqlite" && data.size() >= 100) {
        uint16_t pageSize = (data[16] << 8) | data[17];
        return (pageSize >= 512 && pageSize <= 65536 && (pageSize & (pageSize - 1)) == 0);
    }
    if (ext == "evtx" && data.size() >= 128) {
        uint32_t headerSize = *reinterpret_cast<const uint32_t*>(&data[0x2C]);
        return headerSize == 4096 || headerSize == 128;
    }
    if (ext == "regf" && data.size() >= 4096) {
        return (std::memcmp(&data[0], "regf", 4) == 0);
    }
    if (ext == "pdf" && data.size() >= 64) {
        std::string sample(data.begin(), data.begin() + std::min<size_t>(data.size(), 1024));
        return sample.find("/Root") != std::string::npos || sample.find("/Pages") != std::string::npos || sample.find("/Type") != std::string::npos;
    }
    return true;
}

double FileClassifier::scoreIntegrity(const FileSignature& sig, const std::vector<uint8_t>& buffer, bool footerFound, bool gapReconstructed) {
    double score = 30.0;
    if (footerFound) score += 35.0;
    if (gapReconstructed) score += 15.0;

    double entropy = calculateEntropy(buffer);
    if ((sig.extension == "jpg" || sig.extension == "png" || sig.extension == "zip" || sig.extension == "mp4") && entropy > 6.8) {
        score += 20.0;
    } else if ((sig.extension == "pdf" || sig.extension == "sqlite" || sig.extension == "evtx" || sig.extension == "regf") && entropy > 3.8 && entropy < 7.8) {
        score += 20.0;
    }

    if (validateInternalStructure(sig.extension, buffer)) {
        score += 15.0;
    }

    return std::min(100.0, score);
}
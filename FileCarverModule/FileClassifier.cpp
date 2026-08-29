#include "FileCarver.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <array>

// Fast precomputed Shannon Entropy Lookup Table for frequencies
struct EntropyLUT {
    std::array<double, 65536> table;
    EntropyLUT() {
        table[0] = 0.0;
        for (size_t i = 1; i < 65536; ++i) {
            table[i] = static_cast<double>(i) * std::log2(static_cast<double>(i));
        }
    }
};

static const EntropyLUT g_entropyLUT;

double FileClassifier::calculateEntropy(const uint8_t* data, size_t size) {
    if (size == 0) return 0.0;

    // Fast sampling: inspect up to 64 KB to achieve sub-millisecond classification
    size_t sampleSize = std::min<size_t>(size, 65535);
    std::array<uint16_t, 256> frequencies = {0};

    for (size_t i = 0; i < sampleSize; ++i) {
        frequencies[data[i]]++;
    }

    double sumClnC = 0.0;
    for (int i = 0; i < 256; ++i) {
        uint16_t count = frequencies[i];
        if (count > 0) {
            sumClnC += g_entropyLUT.table[count];
        }
    }

    double invN = 1.0 / static_cast<double>(sampleSize);
    return std::log2(static_cast<double>(sampleSize)) - (sumClnC * invN);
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
        return (std::memcmp(data.data(), "regf", 4) == 0);
    }
    if (ext == "pdf" && data.size() >= 64) {
        std::string sample(reinterpret_cast<const char*>(data.data()), std::min<size_t>(data.size(), 1024));
        return sample.find("/Root") != std::string::npos || sample.find("/Pages") != std::string::npos || sample.find("/Type") != std::string::npos;
    }
    return true;
}

double FileClassifier::scoreIntegrity(const FileSignature& sig, const std::vector<uint8_t>& buffer, bool footerFound, bool gapReconstructed) {
    double score = 30.0;
    if (footerFound) score += 35.0;
    if (gapReconstructed) score += 15.0;

    double entropy = calculateEntropy(buffer.data(), buffer.size());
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
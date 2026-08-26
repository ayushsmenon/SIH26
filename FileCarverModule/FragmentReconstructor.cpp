// FileCarverModule/FragmentReconstructor.cpp
#include "FileCarver.hpp"
#include <algorithm>

std::vector<uint8_t> FragmentReconstructor::reconstructStream(const std::vector<uint8_t>& disk, size_t start, size_t length) {
    if (start >= disk.size()) return {};
    size_t actualLength = std::min(length, disk.size() - start);
    return std::vector<uint8_t>(disk.begin() + start, disk.begin() + start + actualLength);
}

bool FragmentReconstructor::attemptBifragmentGapRecovery(const std::vector<uint8_t>& disk, size_t headerOffset, const FileSignature& sig,
                                                        std::vector<uint8_t>& outPayload, size_t& outTotalLength) {
    constexpr size_t clusterSize = 4096;
    constexpr size_t maxGapClusters = 32;
    size_t firstPartLimit = std::min(sig.maxCarveSize, disk.size() - headerOffset);

    size_t footerPos = std::string::npos;
    if (!sig.footer.empty()) {
        for (size_t i = headerOffset + sig.header.size(); i + sig.footer.size() <= headerOffset + firstPartLimit; ++i) {
            if (std::equal(sig.footer.begin(), sig.footer.end(), disk.begin() + i)) {
                footerPos = i + sig.footer.size();
                break;
            }
        }
    }

    if (footerPos != std::string::npos) {
        outTotalLength = footerPos - headerOffset;
        outPayload = reconstructStream(disk, headerOffset, outTotalLength);
        return false; // Contiguous recovery
    }

    // Bifragment Gap Search: Locate second fragment containing structural footer
    size_t firstPartLength = clusterSize * 2;
    if (headerOffset + firstPartLength >= disk.size()) return false;

    for (size_t gap = 1; gap <= maxGapClusters; ++gap) {
        size_t secondFragStart = headerOffset + firstPartLength + (gap * clusterSize);
        if (secondFragStart + clusterSize >= disk.size()) break;

        for (size_t j = secondFragStart; j + sig.footer.size() <= std::min(disk.size(), secondFragStart + (sig.maxCarveSize - firstPartLength)); ++j) {
            if (std::equal(sig.footer.begin(), sig.footer.end(), disk.begin() + j)) {
                size_t secondPartLength = (j + sig.footer.size()) - secondFragStart;
                
                outPayload.reserve(firstPartLength + secondPartLength);
                outPayload.insert(outPayload.end(), disk.begin() + headerOffset, disk.begin() + headerOffset + firstPartLength);
                outPayload.insert(outPayload.end(), disk.begin() + secondFragStart, disk.begin() + secondFragStart + secondPartLength);
                outTotalLength = outPayload.size();
                return true; // Fragment reconstructed
            }
        }
    }

    return false;
}
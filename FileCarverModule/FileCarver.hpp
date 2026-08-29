#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#include <string>
#include <vector>
#include <array>

enum class CarveStrategy {
    CONTIGUOUS,
    BIFRAGMENT_GAP
};

struct FileSignature {
    std::string extension;
    std::string mimeType;
    std::vector<uint8_t> header;
    std::vector<uint8_t> footer;
    size_t maxCarveSize;
    CarveStrategy strategy;
};

struct CarvedFile {
    std::string filename;
    std::string extension;
    uint64_t offset;
    size_t size;
    double confidenceScore;
    std::vector<uint8_t> payload;
    bool isFragmentReconstructed;
};

class SignatureScanner {
public:
    static std::vector<FileSignature> getDefaultSignatures();
};

class FileClassifier {
public:
    static double calculateEntropy(const uint8_t* data, size_t size);
    static double scoreIntegrity(const FileSignature& sig, const std::vector<uint8_t>& buffer, bool footerFound, bool gapReconstructed);
    static bool validateInternalStructure(const std::string& ext, const std::vector<uint8_t>& data);
};

class FragmentReconstructor {
public:
    static std::vector<uint8_t> reconstructStream(const std::vector<uint8_t>& disk, size_t start, size_t length);
    static bool attemptBifragmentGapRecovery(const std::vector<uint8_t>& disk, size_t headerOffset, const FileSignature& sig,
                                            std::vector<uint8_t>& outPayload, size_t& outTotalLength);
};

class FileCarver {
public:
    FileCarver();
    std::vector<CarvedFile> scanAndCarve(const std::string& diskTargetPath);
    int saveArtifacts(const std::vector<CarvedFile>& artifacts, const std::string& outputDir);

private:
    std::vector<FileSignature> signatures;
    std::array<std::vector<const FileSignature*>, 256> sigLookup;
    void buildLookupTable();

    static bool retrieveVolumeBitmap(HANDLE hVolume, std::vector<uint8_t>& outBitmap, uint64_t& outTotalClusters, uint32_t& outClusterSize);
    static bool isClusterAllocated(const std::vector<uint8_t>& bitmap, uint64_t clusterIndex);
};
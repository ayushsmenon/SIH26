// FileCarverModule/FileCarver.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "FileCarver.hpp"
#include "AuditLogger.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#endif

FileCarver::FileCarver() {
    signatures = SignatureScanner::getDefaultSignatures();
}

std::vector<CarvedFile> FileCarver::scanAndCarve(const std::string& diskTargetPath) {
    std::vector<CarvedFile> recovered;
    std::string targetVolume = diskTargetPath;
    if (targetVolume.length() == 2 && targetVolume[1] == ':') {
        targetVolume = "\\\\.\\" + targetVolume;
    }

    constexpr size_t sectorChunk = 8 * 1024 * 1024;
    std::vector<uint8_t> chunkBuffer(sectorChunk);
    uint64_t globalOffset = 0;
    int count = 0;

#if defined(_WIN32)
    HANDLE hDrive = CreateFileA(targetVolume.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);

    if (hDrive != INVALID_HANDLE_VALUE) {
        DWORD bytesRead = 0;
        while (ReadFile(hDrive, chunkBuffer.data(), static_cast<DWORD>(chunkBuffer.size()), &bytesRead, NULL) && bytesRead > 0) {
            for (size_t i = 0; i < bytesRead; ++i) {
                for (const auto& sig : signatures) {
                    if (i + sig.header.size() <= bytesRead &&
                        std::equal(sig.header.begin(), sig.header.end(), chunkBuffer.begin() + i)) {

                        std::vector<uint8_t> fileData;
                        size_t fileLen = 0;
                        bool isReconstructed = false;
                        bool footerFound = false;

                        if (sig.strategy == CarveStrategy::BIFRAGMENT_GAP && !sig.footer.empty()) {
                            isReconstructed = FragmentReconstructor::attemptBifragmentGapRecovery(
                                chunkBuffer, i, sig, fileData, fileLen);
                            footerFound = !fileData.empty();
                        }

                        if (fileData.empty()) {
                            size_t maxEnd = std::min<size_t>(bytesRead, i + sig.maxCarveSize);
                            size_t footerEnd = 0;

                            if (!sig.footer.empty()) {
                                for (size_t j = i + sig.header.size(); j + sig.footer.size() <= maxEnd; ++j) {
                                    if (std::equal(sig.footer.begin(), sig.footer.end(), chunkBuffer.begin() + j)) {
                                        footerEnd = j + sig.footer.size();
                                        footerFound = true;
                                        break;
                                    }
                                }
                            }

                            fileLen = footerFound ? (footerEnd - i) : std::min(sig.maxCarveSize, bytesRead - i);
                            fileData = FragmentReconstructor::reconstructStream(chunkBuffer, i, fileLen);
                        }

                        double confidence = FileClassifier::scoreIntegrity(sig, fileData, footerFound, isReconstructed);
                        std::string fname = (isReconstructed ? "gap_reconstructed_" : "carved_artifact_") +
                                            std::to_string(++count) + "." + sig.extension;

                        recovered.push_back({fname, sig.extension, globalOffset + i, fileLen, confidence, std::move(fileData), isReconstructed});
                        AuditLogger::getInstance().log("FORENSIC_CARVER", "DISCOVERY", "SUCCESS",
                            fname + " @ 0x" + std::to_string(globalOffset + i) + " (" + std::to_string(confidence) + "%)");
                        break;
                    }
                }
            }
            globalOffset += bytesRead;
            if (globalOffset >= 150 * 1024 * 1024) break;
        }
        CloseHandle(hDrive);
        return recovered;
    }
#endif

    std::ifstream disk(diskTargetPath, std::ios::binary);
    if (!disk.is_open()) return recovered;

    while (disk.read(reinterpret_cast<char*>(chunkBuffer.data()), chunkBuffer.size()) || disk.gcount() > 0) {
        size_t bytesRead = disk.gcount();
        for (size_t i = 0; i < bytesRead; ++i) {
            for (const auto& sig : signatures) {
                if (i + sig.header.size() <= bytesRead &&
                    std::equal(sig.header.begin(), sig.header.end(), chunkBuffer.begin() + i)) {

                    std::vector<uint8_t> fileData;
                    size_t fileLen = 0;
                    bool isReconstructed = false;
                    bool footerFound = false;

                    if (sig.strategy == CarveStrategy::BIFRAGMENT_GAP && !sig.footer.empty()) {
                        isReconstructed = FragmentReconstructor::attemptBifragmentGapRecovery(
                            chunkBuffer, i, sig, fileData, fileLen);
                        footerFound = !fileData.empty();
                    }

                    if (fileData.empty()) {
                        size_t maxEnd = std::min<size_t>(bytesRead, i + sig.maxCarveSize);
                        size_t footerEnd = 0;

                        if (!sig.footer.empty()) {
                            for (size_t j = i + sig.header.size(); j + sig.footer.size() <= maxEnd; ++j) {
                                if (std::equal(sig.footer.begin(), sig.footer.end(), chunkBuffer.begin() + j)) {
                                    footerEnd = j + sig.footer.size();
                                    footerFound = true;
                                    break;
                                }
                            }
                        }

                        fileLen = footerFound ? (footerEnd - i) : std::min(sig.maxCarveSize, bytesRead - i);
                        fileData = FragmentReconstructor::reconstructStream(chunkBuffer, i, fileLen);
                    }

                    double confidence = FileClassifier::scoreIntegrity(sig, fileData, footerFound, isReconstructed);
                    std::string fname = (isReconstructed ? "gap_reconstructed_" : "carved_artifact_") +
                                        std::to_string(++count) + "." + sig.extension;

                    recovered.push_back({fname, sig.extension, globalOffset + i, fileLen, confidence, std::move(fileData), isReconstructed});
                    break;
                }
            }
        }
        globalOffset += bytesRead;
    }
    return recovered;
}

int FileCarver::saveArtifacts(const std::vector<CarvedFile>& artifacts, const std::string& outputDir) {
    std::filesystem::create_directories(outputDir);
    int savedCount = 0;

    for (const auto& a : artifacts) {
        std::string fullPath = outputDir + "/" + a.filename;
        std::ofstream out(fullPath, std::ios::binary);
        if (out.is_open()) {
            out.write(reinterpret_cast<const char*>(a.payload.data()), a.payload.size());
            out.close();
            savedCount++;
            AuditLogger::getInstance().log("FORENSIC_RECOVERY", "RESTORE_ARTIFACT", "SUCCESS",
                a.filename + (a.isFragmentReconstructed ? " [BIFRAGMENT RECONSTRUCTED]" : "") + " -> " + fullPath);
        }
    }
    return savedCount;
}
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "FileCarver.hpp"
#include "AuditLogger.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <vector>
#include <cstring>
#include <thread>
#include <future>
#include <mutex>

FileCarver::FileCarver() {
    signatures = SignatureScanner::getDefaultSignatures();
    buildLookupTable();
}

void FileCarver::buildLookupTable() {
    for (auto& list : sigLookup) {
        list.clear();
    }
    for (const auto& sig : signatures) {
        if (!sig.header.empty()) {
            sigLookup[sig.header[0]].push_back(&sig);
        }
    }
}

bool FileCarver::retrieveVolumeBitmap(HANDLE hVolume, std::vector<uint8_t>& outBitmap, uint64_t& outTotalClusters, uint32_t& outClusterSize) {
    outClusterSize = 4096;
    outTotalClusters = 0;
    outBitmap.clear();

    STARTING_LCN_INPUT_BUFFER inputLcn = {};
    inputLcn.StartingLcn.QuadPart = 0;

    DWORD bufferSize = 8 * 1024 * 1024;
    std::vector<uint8_t> rawBuffer(bufferSize);
    DWORD bytesReturned = 0;

    if (!DeviceIoControl(hVolume, FSCTL_GET_VOLUME_BITMAP,
                         &inputLcn, sizeof(inputLcn),
                         rawBuffer.data(), bufferSize,
                         &bytesReturned, NULL)) {
        return false;
    }

    auto* bitmapHeader = reinterpret_cast<VOLUME_BITMAP_BUFFER*>(rawBuffer.data());
    outTotalClusters = static_cast<uint64_t>(bitmapHeader->BitmapSize.QuadPart);
    
    size_t bitmapBytes = (outTotalClusters + 7) / 8;
    size_t payloadBytes = bytesReturned - offsetof(VOLUME_BITMAP_BUFFER, Buffer);
    size_t copyBytes = std::min(bitmapBytes, payloadBytes);

    outBitmap.resize(bitmapBytes, 0);
    std::memcpy(outBitmap.data(), bitmapHeader->Buffer, copyBytes);

    AuditLogger::getInstance().log("BITMAP_PARSER", "FETCH_BITMAP", "SUCCESS",
        "Retrieved allocation bitmap for " + std::to_string(outTotalClusters) + " clusters.");
    return true;
}

bool FileCarver::isClusterAllocated(const std::vector<uint8_t>& bitmap, uint64_t clusterIndex) {
    size_t byteIdx = clusterIndex / 8;
    if (byteIdx >= bitmap.size()) return false;
    uint8_t bitPos = static_cast<uint8_t>(clusterIndex % 8);
    return (bitmap[byteIdx] & (1 << bitPos)) != 0;
}

std::vector<CarvedFile> FileCarver::scanAndCarve(const std::string& diskTargetPath) {
    std::vector<CarvedFile> recovered;
    std::string targetVolume = diskTargetPath;
    if (targetVolume.length() == 2 && targetVolume[1] == ':') {
        targetVolume = "\\\\.\\" + targetVolume;
    }

    constexpr size_t CHUNK_SIZE = 16 * 1024 * 1024; 
    constexpr size_t OVERLAP_SIZE = 64 * 1024;
    std::vector<uint8_t> chunkBuffer(CHUNK_SIZE + OVERLAP_SIZE);
    size_t carryOver = 0;
    uint64_t globalOffset = 0;

    const unsigned int numThreads = std::max(1u, std::thread::hardware_concurrency());
    bool useFallback = true;

#if defined(_WIN32)
    HANDLE hDrive = CreateFileA(targetVolume.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);

    if (hDrive != INVALID_HANDLE_VALUE) {
        useFallback = false;
        std::vector<uint8_t> volumeBitmap;
        uint64_t totalClusters = 0;
        uint32_t clusterSize = 4096;
        bool hasBitmap = retrieveVolumeBitmap(hDrive, volumeBitmap, totalClusters, clusterSize);

        if (hasBitmap) {
            AuditLogger::getInstance().log("FORENSIC_CARVER", "BITMAP_ACCELERATION", "ACTIVE",
                "Skipping allocated clusters via NTFS $Bitmap filter.");
        }

        DWORD bytesRead = 0;
        while (true) {
            if (hasBitmap && clusterSize > 0) {
                uint64_t currentCluster = globalOffset / clusterSize;
                uint64_t skipClusters = 0;
                while ((currentCluster + skipClusters) < totalClusters &&
                       isClusterAllocated(volumeBitmap, currentCluster + skipClusters)) {
                    skipClusters++;
                }

                if (skipClusters > 64) {
                    uint64_t skipBytes = skipClusters * clusterSize;
                    LARGE_INTEGER liSkip;
                    liSkip.QuadPart = static_cast<LONGLONG>(globalOffset + skipBytes);
                    SetFilePointerEx(hDrive, liSkip, NULL, FILE_BEGIN);
                    globalOffset += skipBytes;
                    carryOver = 0;
                    continue;
                }
            }

            if (!ReadFile(hDrive, chunkBuffer.data() + carryOver, static_cast<DWORD>(CHUNK_SIZE), &bytesRead, NULL) || (bytesRead + carryOver) == 0) {
                break;
            }

            size_t totalBytesInBuf = carryOver + bytesRead;
            std::vector<std::future<std::vector<CarvedFile>>> futures;
            
            // Align thread subchunks to 512-byte boundaries
            size_t subChunkSize = ((totalBytesInBuf / numThreads) / 512) * 512;
            constexpr size_t MAX_SIG_HEADER = 16;

            for (unsigned int t = 0; t < numThreads; ++t) {
                size_t startIdx = t * subChunkSize;
                size_t endIdx = (t == numThreads - 1) ? totalBytesInBuf : std::min(totalBytesInBuf, (t + 1) * subChunkSize + MAX_SIG_HEADER);

                futures.push_back(std::async(std::launch::async, [this, &chunkBuffer, startIdx, endIdx, totalBytesInBuf, globalOffset]() {
                    std::vector<CarvedFile> localFound;

                    // Sector-aligned stepping (512 bytes)
                    for (size_t i = startIdx; i < endIdx; i += 512) {
                        uint8_t firstByte = chunkBuffer[i];
                        const auto& matchingSigs = sigLookup[firstByte];
                        if (matchingSigs.empty()) continue; 

                        for (const FileSignature* pSig : matchingSigs) {
                            const auto& sig = *pSig;
                            if (i + sig.header.size() <= totalBytesInBuf &&
                                std::memcmp(sig.header.data(), &chunkBuffer[i], sig.header.size()) == 0) {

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
                                    size_t maxEnd = std::min<size_t>(totalBytesInBuf, i + sig.maxCarveSize);
                                    size_t footerEnd = 0;

                                    if (!sig.footer.empty()) {
                                        // std::search is highly optimized for memory block scanning
                                        auto it = std::search(
                                            chunkBuffer.begin() + i + sig.header.size(),
                                            chunkBuffer.begin() + maxEnd,
                                            sig.footer.begin(), sig.footer.end()
                                        );
                                        
                                        if (it != chunkBuffer.begin() + maxEnd) {
                                            footerEnd = std::distance(chunkBuffer.begin(), it) + sig.footer.size();
                                            footerFound = true;
                                        }
                                    }

                                    fileLen = footerFound ? (footerEnd - i) : std::min(sig.maxCarveSize, totalBytesInBuf - i);
                                    fileData = FragmentReconstructor::reconstructStream(chunkBuffer, i, fileLen);
                                }

                                double confidence = FileClassifier::scoreIntegrity(sig, fileData, footerFound, isReconstructed);
                                localFound.push_back({"", sig.extension, globalOffset + i, fileLen, confidence, std::move(fileData), isReconstructed});
                                
                                // Fast-forward pointer to skip inner payload
                                if (fileLen > 512) {
                                    i += ((fileLen / 512) * 512) - 512;
                                }
                                break;
                            }
                        }
                    }
                    return localFound;
                }));
            }

            for (auto& f : futures) {
                auto batch = f.get();
                for (auto& item : batch) {
                    recovered.push_back(std::move(item));
                }
            }

            globalOffset += bytesRead;
            if (bytesRead >= OVERLAP_SIZE) {
                std::memcpy(chunkBuffer.data(), chunkBuffer.data() + bytesRead, OVERLAP_SIZE);
                carryOver = OVERLAP_SIZE;
            } else {
                carryOver = 0;
            }
        }
        CloseHandle(hDrive);
    }
#endif

    if (useFallback) {
        std::ifstream disk(diskTargetPath, std::ios::binary);
        if (disk.is_open()) {
            while (disk.read(reinterpret_cast<char*>(chunkBuffer.data() + carryOver), CHUNK_SIZE) || disk.gcount() > 0) {
                size_t bytesRead = disk.gcount();
                size_t totalBytesInBuf = carryOver + bytesRead;

                for (size_t i = 0; i < totalBytesInBuf; i += 512) {
                    uint8_t firstByte = chunkBuffer[i];
                    const auto& matchingSigs = sigLookup[firstByte];
                    if (matchingSigs.empty()) continue;

                    for (const FileSignature* pSig : matchingSigs) {
                        const auto& sig = *pSig;
                        if (i + sig.header.size() <= totalBytesInBuf &&
                            std::memcmp(sig.header.data(), &chunkBuffer[i], sig.header.size()) == 0) {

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
                                size_t maxEnd = std::min<size_t>(totalBytesInBuf, i + sig.maxCarveSize);
                                size_t footerEnd = 0;

                                if (!sig.footer.empty()) {
                                    auto it = std::search(
                                        chunkBuffer.begin() + i + sig.header.size(),
                                        chunkBuffer.begin() + maxEnd,
                                        sig.footer.begin(), sig.footer.end()
                                    );
                                    
                                    if (it != chunkBuffer.begin() + maxEnd) {
                                        footerEnd = std::distance(chunkBuffer.begin(), it) + sig.footer.size();
                                        footerFound = true;
                                    }
                                }

                                fileLen = footerFound ? (footerEnd - i) : std::min(sig.maxCarveSize, totalBytesInBuf - i);
                                fileData = FragmentReconstructor::reconstructStream(chunkBuffer, i, fileLen);
                            }

                            double confidence = FileClassifier::scoreIntegrity(sig, fileData, footerFound, isReconstructed);
                            recovered.push_back({"", sig.extension, globalOffset + i, fileLen, confidence, std::move(fileData), isReconstructed});
                            
                            if (fileLen > 512) {
                                i += ((fileLen / 512) * 512) - 512;
                            }
                            break;
                        }
                    }
                }

                globalOffset += bytesRead;
                if (bytesRead >= OVERLAP_SIZE) {
                    std::memcpy(chunkBuffer.data(), chunkBuffer.data() + bytesRead, OVERLAP_SIZE);
                    carryOver = OVERLAP_SIZE;
                } else {
                    carryOver = 0;
                }
            }
        }
    }

    std::sort(recovered.begin(), recovered.end(), [](const CarvedFile& a, const CarvedFile& b) {
        return a.offset < b.offset;
    });
    
    recovered.erase(std::unique(recovered.begin(), recovered.end(), [](const CarvedFile& a, const CarvedFile& b) {
        return a.offset == b.offset;
    }), recovered.end());

    int count = 0;
    for (auto& item : recovered) {
        if (item.filename.empty()) {
            item.filename = (item.isFragmentReconstructed ? "gap_reconstructed_" : "carved_artifact_") +
                            std::to_string(++count) + "." + item.extension;
        }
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
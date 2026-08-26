// FileCarverModule/JournalArtifactParser.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winioctl.h>
#include <cstdint>
#include <string>
#include <vector>

struct MFTDeletedRecord {
    uint64_t recordNumber;
    std::string filename;
    uint64_t fileSize;
    bool isDirectory;
    std::string createdTime;
    std::string modifiedTime;
    std::string mftChangedTime;
    uint32_t flags;
};

struct USNJournalEvent {
    uint64_t usn;
    std::string filename;
    std::string reason;
    std::string timestamp;
    uint64_t fileReferenceNumber;
};

struct VSSSnapshot {
    std::string snapshotDevice;
    std::string volumeName;
    std::string creationTimestamp;
};

class JournalArtifactParser {
public:
    static std::vector<MFTDeletedRecord> parseMFTDeletedRecords(const std::string& volumeRoot, size_t maxRecords = 5000);
    static std::vector<USNJournalEvent> parseUSNJournalEvents(const std::string& volumeRoot, size_t maxEvents = 200);
    static std::vector<VSSSnapshot> enumerateShadowCopies(const std::string& volumeRoot);

private:
    static std::string fileTimeToString(const FILETIME& ft);
};
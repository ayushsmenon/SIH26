// FileCarverModule/JournalArtifactParser.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "JournalArtifactParser.hpp"
#include "AuditLogger.hpp"
#include <cstring>
#include <sstream>
#include <iomanip>
#include <iostream>

#pragma pack(push, 1)
struct MFT_RECORD_HEADER {
    char signature[4];          // "FILE"
    uint16_t updateSeqOffset;
    uint16_t updateSeqSize;
    uint64_t lsn;
    uint16_t sequenceCount;
    uint16_t hardLinkCount;
    uint16_t firstAttributeOffset;
    uint16_t flags;             // 0x00=Deleted File, 0x01=Active File, 0x02=Deleted Dir, 0x03=Active Dir
    uint32_t usedBytes;
    uint32_t allocatedBytes;
    uint64_t baseRecordRef;
    uint16_t nextAttrId;
    uint16_t recordNumberLow;
    uint32_t recordNumberHigh;
};

struct ATTRIBUTE_HEADER {
    uint32_t type;              // 0x10 = $STANDARD_INFORMATION, 0x30 = $FILE_NAME, 0x80 = $DATA
    uint32_t length;
    uint8_t nonResident;
    uint8_t nameLength;
    uint16_t nameOffset;
    uint16_t flags;
    uint16_t attributeId;
};

struct STANDARD_INFORMATION {
    FILETIME creationTime;
    FILETIME modificationTime;
    FILETIME mftChangeTime;
    FILETIME lastAccessTime;
    uint32_t fileAttributes;
};

struct FILE_NAME_ATTR {
    uint64_t parentDirRef;
    FILETIME creationTime;
    FILETIME modificationTime;
    FILETIME mftChangeTime;
    FILETIME lastAccessTime;
    uint64_t allocatedSize;
    uint64_t realSize;
    uint32_t flags;
    uint32_t eaReparse;
    uint8_t filenameLength;
    uint8_t filenameNamespace;
    wchar_t filename[1];
};
#pragma pack(pop)

std::string JournalArtifactParser::fileTimeToString(const FILETIME& ft) {
    if (ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0) return "N/A";
    SYSTEMTIME st;
    FILETIME localFt;
    FileTimeToLocalFileTime(&ft, &localFt);
    FileTimeToSystemTime(&localFt, &st);
    std::stringstream ss;
    ss << std::setfill('0') << std::setw(4) << st.wYear << "-"
       << std::setw(2) << st.wMonth << "-"
       << std::setw(2) << st.wDay << " "
       << std::setw(2) << st.wHour << ":"
       << std::setw(2) << st.wMinute << ":"
       << std::setw(2) << st.wSecond;
    return ss.str();
}

std::vector<MFTDeletedRecord> JournalArtifactParser::parseMFTDeletedRecords(const std::string& volumeRoot, size_t maxRecords) {
    std::vector<MFTDeletedRecord> deletedEntries;
    std::string devPath = volumeRoot;
    if (devPath.length() == 2 && devPath[1] == ':') {
        devPath = "\\\\.\\" + devPath;
    }

    HANDLE hVolume = CreateFileA(devPath.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);

    if (hVolume == INVALID_HANDLE_VALUE) {
        AuditLogger::getInstance().log("MFT_PARSER", "OPEN_VOLUME", "FAILED", devPath);
        return deletedEntries;
    }

    constexpr DWORD chunkSize = 1024 * 1024;
    std::vector<uint8_t> buffer(chunkSize);
    DWORD bytesRead = 0;
    uint64_t totalRecordsInspected = 0;

    while (ReadFile(hVolume, buffer.data(), chunkSize, &bytesRead, NULL) && bytesRead >= 1024) {
        for (DWORD i = 0; i + 1024 <= bytesRead; i += 1024) {
            auto* hdr = reinterpret_cast<MFT_RECORD_HEADER*>(&buffer[i]);
            if (std::memcmp(hdr->signature, "FILE", 4) == 0) {
                totalRecordsInspected++;

                if (hdr->flags == 0x00 || hdr->flags == 0x02) {
                    MFTDeletedRecord rec = {};
                    rec.recordNumber = (static_cast<uint64_t>(hdr->recordNumberHigh) << 16) | hdr->recordNumberLow;
                    rec.isDirectory = (hdr->flags == 0x02);
                    rec.flags = hdr->flags;
                    rec.filename = "ORPHANED_MFT_RECORD_" + std::to_string(rec.recordNumber);

                    DWORD attrOffset = hdr->firstAttributeOffset;
                    while (attrOffset + sizeof(ATTRIBUTE_HEADER) <= hdr->usedBytes && attrOffset < 1024) {
                        auto* attr = reinterpret_cast<ATTRIBUTE_HEADER*>(&buffer[i + attrOffset]);
                        if (attr->type == 0xFFFFFFFF || attr->length == 0) break;

                        if (attr->type == 0x10 && !attr->nonResident) {
                            uint16_t valOffset = *reinterpret_cast<uint16_t*>(&buffer[i + attrOffset + 20]);
                            if (attrOffset + valOffset + sizeof(STANDARD_INFORMATION) <= 1024) {
                                auto* si = reinterpret_cast<STANDARD_INFORMATION*>(&buffer[i + attrOffset + valOffset]);
                                rec.createdTime = fileTimeToString(si->creationTime);
                                rec.modifiedTime = fileTimeToString(si->modificationTime);
                                rec.mftChangedTime = fileTimeToString(si->mftChangeTime);
                            }
                        } else if (attr->type == 0x30 && !attr->nonResident) {
                            uint16_t valOffset = *reinterpret_cast<uint16_t*>(&buffer[i + attrOffset + 20]);
                            if (attrOffset + valOffset + sizeof(FILE_NAME_ATTR) <= 1024) {
                                auto* fn = reinterpret_cast<FILE_NAME_ATTR*>(&buffer[i + attrOffset + valOffset]);
                                if (fn->filenameLength > 0 && attrOffset + valOffset + sizeof(FILE_NAME_ATTR) + (fn->filenameLength * 2) <= 1024) {
                                    std::wstring wname(fn->filename, fn->filenameLength);
                                    rec.filename = std::string(wname.begin(), wname.end());
                                    rec.fileSize = fn->realSize;
                                }
                            }
                        }
                        attrOffset += attr->length;
                    }

                    deletedEntries.push_back(rec);
                    if (deletedEntries.size() >= maxRecords) goto finish_scan;
                }
            }
        }
        if (totalRecordsInspected >= 100000) break;
    }

finish_scan:
    CloseHandle(hVolume);
    AuditLogger::getInstance().log("MFT_PARSER", "CARVE_ORPHANS", "SUCCESS",
        "Discovered " + std::to_string(deletedEntries.size()) + " deleted MFT records on " + volumeRoot);
    return deletedEntries;
}

std::vector<USNJournalEvent> JournalArtifactParser::parseUSNJournalEvents(const std::string& volumeRoot, size_t maxEvents) {
    std::vector<USNJournalEvent> events;
    std::string devPath = volumeRoot;
    if (devPath.length() == 2 && devPath[1] == ':') {
        devPath = "\\\\.\\" + devPath;
    }

    HANDLE hVolume = CreateFileA(devPath.c_str(), GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, 0, NULL);
    if (hVolume == INVALID_HANDLE_VALUE) return events;

    USN_JOURNAL_DATA journalData;
    DWORD bytesReturned = 0;
    if (!DeviceIoControl(hVolume, FSCTL_QUERY_USN_JOURNAL, NULL, 0,
                         &journalData, sizeof(journalData), &bytesReturned, NULL)) {
        CloseHandle(hVolume);
        return events;
    }

    MFT_ENUM_DATA enumData = {};
    enumData.StartFileReferenceNumber = 0;
    enumData.LowUsn = 0;
    enumData.HighUsn = journalData.NextUsn;

    constexpr DWORD bufSize = 64 * 1024;
    std::vector<uint8_t> buffer(bufSize);

    while (DeviceIoControl(hVolume, FSCTL_ENUM_USN_DATA, &enumData, sizeof(enumData),
                           buffer.data(), bufSize, &bytesReturned, NULL) && bytesReturned > sizeof(USN)) {

        DWORD offset = sizeof(USN);
        while (offset < bytesReturned) {
            auto* usnRec = reinterpret_cast<PUSN_RECORD>(&buffer[offset]);
            if (usnRec->RecordLength == 0) break;

            std::wstring wname(reinterpret_cast<wchar_t*>(&buffer[offset + usnRec->FileNameOffset]),
                               usnRec->FileNameLength / sizeof(wchar_t));
            std::string fname(wname.begin(), wname.end());

            std::string reasonStr = "";
            if (usnRec->Reason & USN_REASON_FILE_DELETE) reasonStr += "[FILE_DELETED] ";
            if (usnRec->Reason & USN_REASON_DATA_OVERWRITE) reasonStr += "[DATA_OVERWRITTEN] ";
            if (usnRec->Reason & USN_REASON_DATA_TRUNCATION) reasonStr += "[TRUNCATED] ";
            if (usnRec->Reason & USN_REASON_RENAME_OLD_NAME) reasonStr += "[RENAMED_OLD] ";
            if (usnRec->Reason & USN_REASON_SECURITY_CHANGE) reasonStr += "[ACL_CHANGED] ";
            if (reasonStr.empty()) reasonStr = "[METADATA_UPDATE]";

            events.push_back({static_cast<uint64_t>(usnRec->Usn), fname, reasonStr,
                              fileTimeToString(*reinterpret_cast<const FILETIME*>(&usnRec->TimeStamp)),
                              static_cast<uint64_t>(usnRec->FileReferenceNumber)});

            if (events.size() >= maxEvents) goto done_usn;
            offset += usnRec->RecordLength;
        }
        enumData.StartFileReferenceNumber = *reinterpret_cast<DWORDLONG*>(buffer.data());
    }

done_usn:
    CloseHandle(hVolume);
    AuditLogger::getInstance().log("USN_JOURNAL", "QUERY_EVENTS", "SUCCESS",
        "Retrieved " + std::to_string(events.size()) + " historical filesystem timeline events.");
    return events;
}

std::vector<VSSSnapshot> JournalArtifactParser::enumerateShadowCopies(const std::string& volumeRoot) {
    std::vector<VSSSnapshot> snapshots;

    for (int i = 1; i <= 32; ++i) {
        std::string shadowDev = "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy" + std::to_string(i);
        HANDLE hSnap = CreateFileA(shadowDev.c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, 0, NULL);
        if (hSnap != INVALID_HANDLE_VALUE) {
            snapshots.push_back({shadowDev, volumeRoot, "Active Restore Snapshot"});
            CloseHandle(hSnap);
        }
    }

    AuditLogger::getInstance().log("VSS_ENGINE", "PROBE_SNAPSHOTS", "SUCCESS",
        "Discovered " + std::to_string(snapshots.size()) + " Volume Shadow Copies.");
    return snapshots;
}
// FileCarverModule/TimestompDetector.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "TimestompDetector.hpp"
#include "AuditLogger.hpp"
#include <filesystem>
#include <sstream>
#include <iomanip>

std::string TimestompDetector::fileTimeToString(const FILETIME& ft) {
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

TimestompAnomaly TimestompDetector::analyzeFile(const std::string& filePath) {
    TimestompAnomaly report = {filePath, "", "", "", false};

    HANDLE hFile = CreateFileA(filePath.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        report.detectionReason = "Access Denied";
        return report;
    }

    FILETIME creationTime, lastAccessTime, lastWriteTime;
    if (GetFileTime(hFile, &creationTime, &lastAccessTime, &lastWriteTime)) {
        report.siModifiedTime = fileTimeToString(lastWriteTime);

        // Anti-Forensic Indicator 1: Sub-second nanosecond zeroing (common in standard timestomper tools)
        ULARGE_INTEGER uWrite;
        uWrite.LowPart = lastWriteTime.dwLowDateTime;
        uWrite.HighPart = lastWriteTime.dwHighDateTime;

        ULARGE_INTEGER uCreate;
        uCreate.LowPart = creationTime.dwLowDateTime;
        uCreate.HighPart = creationTime.dwHighDateTime;

        // Microsecond & nanosecond precision test (100-nanosecond intervals)
        if ((uWrite.QuadPart % 10000000ULL) == 0 && uWrite.QuadPart != 0) {
            report.isTampered = true;
            report.detectionReason += "[NANOSECOND_ZERO_TRUNCATION] ";
        }

        // Anti-Forensic Indicator 2: Modification date occurs prior to file Creation date
        if (uWrite.QuadPart < uCreate.QuadPart && uWrite.QuadPart != 0) {
            report.isTampered = true;
            report.detectionReason += "[MODIFIED_BEFORE_CREATED_ANOMALY] ";
        }

        // Anti-Forensic Indicator 3: Future Timestamp Manipulation (> Current System Time)
        FILETIME systemFt;
        GetSystemTimeAsFileTime(&systemFt);
        ULARGE_INTEGER uSys;
        uSys.LowPart = systemFt.dwLowDateTime;
        uSys.HighPart = systemFt.dwHighDateTime;

        if (uWrite.QuadPart > uSys.QuadPart) {
            report.isTampered = true;
            report.detectionReason += "[FUTURE_TIMESTAMP_DETECTED] ";
        }
    }

    CloseHandle(hFile);

    if (report.isTampered) {
        AuditLogger::getInstance().log("TIMESTOMP_DETECTOR", "TAMPER_DETECTED", "ALERT",
            filePath + " -> " + report.detectionReason);
    }

    return report;
}

std::vector<TimestompAnomaly> TimestompDetector::scanDirectory(const std::string& dirPath) {
    std::vector<TimestompAnomaly> anomalies;
    std::error_code ec;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dirPath, ec)) {
        if (entry.is_regular_file(ec)) {
            auto a = analyzeFile(entry.path().string());
            if (a.isTampered) {
                anomalies.push_back(a);
            }
        }
    }
    return anomalies;
}
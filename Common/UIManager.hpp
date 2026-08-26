// Common/UIManager.hpp
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>
#include "FileCarver.hpp"
#include "JournalArtifactParser.hpp"
#include "ForensicIntegrityEngine.hpp"
#include "SlackSpaceScrubber.hpp"
#include "TimestompDetector.hpp"

enum class UIViewMode {
    FILE_EXPLORER,
    CARVED_RECOVERY,
    MFT_TIMELINE_VIEW,
    TIMESTOMP_ANOMALY_VIEW
};

class UIManager {
public:
    static bool initializeGUI(HINSTANCE hInstance, int nCmdShow);
    static void runMessageLoop();
    static void refreshDriveList();
    static void populateDirectory(const std::string& folderPath);
    static void populateCarvedResults(const std::vector<CarvedFile>& artifacts);
    static void populateMFTResults(const std::vector<MFTDeletedRecord>& mftRecords);
    static void populateTimestompResults(const std::vector<TimestompAnomaly>& anomalies);
    static void navigateUp();
    static void executeBatchErase();
    static void executeDeepCarveScan();
    static void executeRecoverSelected();
    static void executeWipeEntireDrive();
    static void executeMFTAndJournalAnalysis();
    static void executeIngestForensicImage();
    static void executeSlackPurge();
    static void executeTimestompScan();
    static void executeAuditReport();
    static void verifyParityIntegrity();

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static void createControls(HWND hwnd);
    static void applyThemeFonts(HWND hwnd);
};
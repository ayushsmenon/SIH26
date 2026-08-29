#pragma once

#include <string>
#include <vector>
#include <mutex>
#include <filesystem>
#include <chrono>

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <commctrl.h>

#include "UIMessages.hpp"
#include "FileCarver.hpp"
#include "ForensicIntegrityEngine.hpp"

enum class UIViewMode {
    FILE_EXPLORER,
    CARVED_RECOVERY
};

class UIManager {
public:
    static bool initializeGUI(HINSTANCE hInstance, int nCmdShow);
    static void runMessageLoop();
    static void refreshDriveList();
    static void populateDirectory(const std::string& folderPath);
    static void populateCarvedResults(const std::vector<CarvedFile>& artifacts);
    static void navigateUp();
    
    // Core Module Actions
    static void executeBatchErase();
    static void executeWipeEntireDrive();
    static void executeDeepCarveScan();
    static void executeRecoverSelected();
    static void executeIngestForensicImage();
    static void verifyParityIntegrity();
    static void executeAuditReport();

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static void createControls(HWND hwnd);
    static void applyThemeFonts(HWND hwnd);
};
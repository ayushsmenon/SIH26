// main.cpp
#include "AuditLogger.hpp"
#include "DriveEraser.hpp"
#include "FileEraser.hpp"
#include "FileCarver.hpp"
#include "UIManager.hpp"
#include <windows.h>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    AuditLogger::getInstance().log("SYSTEM_CORE", "INITIALIZE", "OK", "Coordinating forensic sanitization and recovery engines");

    if (!UIManager::initializeGUI(hInstance, nCmdShow)) {
        AuditLogger::getInstance().log("SYSTEM_CORE", "GUI_INIT", "FAILED", "Win32 GUI creation failed");
        return 1;
    }

    UIManager::runMessageLoop();
    AuditLogger::getInstance().log("SYSTEM_CORE", "SHUTDOWN", "OK", "Platform session completed cleanly");
    return 0;
}
#include "AuditLogger.hpp"
#include "DriveEraser.hpp"
#include "FileEraser.hpp"
#include "FileCarver.hpp"
#include "TimestompDetector.hpp"
#include "UIManager.hpp"
#include <windows.h>
#include <shellapi.h>
#include <string>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    int argc;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    if (argc > 1) {
        AuditLogger::getInstance().log("SYSTEM_CORE", "CLI_MODE", "OK", "Headless execution started");
        std::wstring wCmd(argv[1]);

        if (wCmd == L"--erase" && argc >= 4) {
            std::wstring wTarget(argv[2]);
            DriveEraser eraser;
            eraser.sanitize(std::string(wTarget.begin(), wTarget.end()), [](uint64_t w, uint64_t t, int p, int tp, const std::string& pn){});
        } 
        else if (wCmd == L"--carve" && argc >= 5) {
            std::wstring wTarget(argv[2]);
            std::wstring wOut(argv[4]);
            FileCarver carver;
            auto results = carver.scanAndCarve(std::string(wTarget.begin(), wTarget.end()));
            carver.saveArtifacts(results, std::string(wOut.begin(), wOut.end()));
        } 
        else if (wCmd == L"--verify" && argc >= 3) {
            std::wstring wTarget(argv[2]);
            TimestompDetector::scanDirectory(std::string(wTarget.begin(), wTarget.end()));
        }

        LocalFree(argv);
        return 0;
    }
    LocalFree(argv);

    AuditLogger::getInstance().log("SYSTEM_CORE", "INITIALIZE", "OK", "Coordinating forensic sanitization and recovery engines");

    if (!UIManager::initializeGUI(hInstance, nCmdShow)) {
        AuditLogger::getInstance().log("SYSTEM_CORE", "GUI_INIT", "FAILED", "Win32 GUI creation failed");
        return 1;
    }

    UIManager::runMessageLoop();
    AuditLogger::getInstance().log("SYSTEM_CORE", "SHUTDOWN", "OK", "Platform session completed cleanly");
    return 0;
}
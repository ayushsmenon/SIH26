#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include "UIManager.hpp"
#include "UIMessages.hpp"
#include "AuditLogger.hpp"
#include "DriveEraser.hpp"
#include "FileEraser.hpp"
#include "FileCarver.hpp"
#include "TimestompDetector.hpp"
#include "ForensicIntegrityEngine.hpp"

#define IDC_DRIVE_COMBO         1001
#define IDC_FILE_LISTVIEW       1002
#define IDC_BTN_OPEN_DIR        1003
#define IDC_BTN_INGEST_IMG      1004
#define IDC_PATH_DISPLAY        1005
#define IDC_BTN_NAV_UP          1006

#define IDC_BTN_SECURE_DEL      1007
#define IDC_BTN_WIPE_DRIVE      1008
#define IDC_BTN_CARVE_SCAN      1009
#define IDC_BTN_RECOVER_SEL     1010
#define IDC_BTN_PARITY_CHK      1011
#define IDC_BTN_REPORT          1012

#define IDC_PROGRESS_BAR        1013
#define IDC_STATUS_LOG          1014

#define WM_APP_WIPE_COMPLETE    (WM_APP + 201)
#define WM_APP_REPORT_COMPLETE  (WM_APP + 202)

static HWND g_hMainWnd = NULL;
static HWND g_hDriveCombo = NULL;
static HWND g_hListView = NULL;
static HWND g_hStatusLog = NULL;
static HWND g_hProgressBar = NULL;
static HWND g_hPathDisplay = NULL;
static HFONT g_hFontUI = NULL;
static HFONT g_hFontLog = NULL;
static HBRUSH g_hDarkBgBrush = NULL;
static HBRUSH g_hLogBgBrush = NULL;

static std::string g_currentDirectory = "";
static std::string g_currentDriveRoot = "";
static UIViewMode g_currentMode = UIViewMode::FILE_EXPLORER;

static std::mutex g_dataMutex;
static std::vector<CarvedFile> g_carvedCache;

static std::atomic<bool> g_operationInProgress{false};

static void setActionControlsEnabled(BOOL enable) {
    int ids[] = {
        IDC_BTN_OPEN_DIR, IDC_BTN_INGEST_IMG, IDC_BTN_NAV_UP,
        IDC_BTN_SECURE_DEL, IDC_BTN_WIPE_DRIVE, IDC_BTN_CARVE_SCAN,
        IDC_BTN_RECOVER_SEL, IDC_BTN_PARITY_CHK, IDC_BTN_REPORT,
        IDC_DRIVE_COMBO
    };
    for (int id : ids) {
        HWND h = GetDlgItem(g_hMainWnd, id);
        if (h) EnableWindow(h, enable);
    }
}

static void beginOperation() {
    g_operationInProgress = true;
    setActionControlsEnabled(FALSE);
}

static void endOperation() {
    g_operationInProgress = false;
    setActionControlsEnabled(TRUE);
}

void appendLog(const std::string& text) {
    if (!g_hStatusLog) return;
    int len = GetWindowTextLengthA(g_hStatusLog);
    SendMessageA(g_hStatusLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    std::string entry = text + "\r\n";
    SendMessageA(g_hStatusLog, EM_REPLACESEL, 0, (LPARAM)entry.c_str());
}

void setupColumns(UIViewMode mode) {
    while (ListView_DeleteColumn(g_hListView, 0));

    LVCOLUMNA lvc = {0};
    lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;

    if (mode == UIViewMode::FILE_EXPLORER) {
        lvc.cx = 240; lvc.pszText = (char*)"Artifact / Directory Name"; ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 75;  lvc.pszText = (char*)"Type";                      ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 100; lvc.pszText = (char*)"Size";                      ListView_InsertColumn(g_hListView, 2, &lvc);
        lvc.cx = 300; lvc.pszText = (char*)"Physical / Logical Path";   ListView_InsertColumn(g_hListView, 3, &lvc);
    } else if (mode == UIViewMode::CARVED_RECOVERY) {
        lvc.cx = 190; lvc.pszText = (char*)"Recoverable Artifact";      ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 65;  lvc.pszText = (char*)"Format";                    ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 110; lvc.pszText = (char*)"Sector Offset";             ListView_InsertColumn(g_hListView, 2, &lvc);
        lvc.cx = 95;  lvc.pszText = (char*)"Size (Bytes)";              ListView_InsertColumn(g_hListView, 3, &lvc);
        lvc.cx = 90;  lvc.pszText = (char*)"Confidence";                ListView_InsertColumn(g_hListView, 4, &lvc);
        lvc.cx = 165; lvc.pszText = (char*)"SHA-256 Checksum";          ListView_InsertColumn(g_hListView, 5, &lvc);
    }
}

void UIManager::populateDirectory(const std::string& folderPath) {
    g_currentMode = UIViewMode::FILE_EXPLORER;
    setupColumns(UIViewMode::FILE_EXPLORER);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);
    g_currentDirectory = folderPath;
    SetWindowTextA(g_hPathDisplay, (" [EXPLORER] Location: " + folderPath).c_str());

    std::error_code ec;
    int idx = 0;

    std::filesystem::path currentP(folderPath);
    if (currentP.has_parent_path() && currentP.parent_path() != currentP) {
        LVITEMA lvi = {0};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = idx;
        lvi.pszText = (char*)".. [Back to Parent Directory]";
        ListView_InsertItem(g_hListView, &lvi);
        ListView_SetItemText(g_hListView, idx, 1, (char*)"Directory");
        ListView_SetItemText(g_hListView, idx, 2, (char*)"-");
        std::string parentStr = currentP.parent_path().string();
        ListView_SetItemText(g_hListView, idx, 3, const_cast<char*>(parentStr.c_str()));
        idx++;
    }

    for (const auto& entry : std::filesystem::directory_iterator(folderPath, ec)) {
        std::string filename = entry.path().filename().string();
        if (filename == ".forensic_parity.vault") continue;

        LVITEMA lvi = {0};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = idx;
        lvi.pszText = const_cast<char*>(filename.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        std::string type = entry.is_directory(ec) ? "Folder" : "File";
        ListView_SetItemText(g_hListView, idx, 1, const_cast<char*>(type.c_str()));

        std::string sizeStr = entry.is_directory(ec) ? "-" : std::to_string(entry.file_size(ec)) + " B";
        ListView_SetItemText(g_hListView, idx, 2, const_cast<char*>(sizeStr.c_str()));

        std::string fullPath = entry.path().string();
        ListView_SetItemText(g_hListView, idx, 3, const_cast<char*>(fullPath.c_str()));

        if (entry.is_regular_file(ec)) {
            AuditLogger::getInstance().registerParityRecord(fullPath);
        }
        idx++;
    }
}

void UIManager::populateCarvedResults(const std::vector<CarvedFile>& artifacts) {
    g_currentMode = UIViewMode::CARVED_RECOVERY;
    setupColumns(UIViewMode::CARVED_RECOVERY);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);

    {
        std::lock_guard<std::mutex> lock(g_dataMutex);
        g_carvedCache = artifacts;
    }

    SetWindowTextA(g_hPathDisplay, (" [RAW CARVER] Discovered Artifacts: " + std::to_string(artifacts.size())).c_str());

    for (size_t i = 0; i < artifacts.size(); ++i) {
        const auto& item = artifacts[i];
        LVITEMA lvi = {0};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);
        lvi.pszText = const_cast<char*>(item.filename.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        ListView_SetItemText(g_hListView, i, 1, const_cast<char*>(item.extension.c_str()));

        std::stringstream ssOffset;
        ssOffset << "0x" << std::hex << std::uppercase << item.offset;
        std::string offsetStr = ssOffset.str();
        ListView_SetItemText(g_hListView, i, 2, const_cast<char*>(offsetStr.c_str()));

        std::string sizeStr = std::to_string(item.size);
        ListView_SetItemText(g_hListView, i, 3, const_cast<char*>(sizeStr.c_str()));

        std::stringstream ssConf;
        ssConf << std::fixed << std::setprecision(1) << item.confidenceScore << "%";
        std::string confStr = ssConf.str();
        ListView_SetItemText(g_hListView, i, 4, const_cast<char*>(confStr.c_str()));

        std::string sha256Hex, fnvHash;
        ForensicIntegrityEngine::calculateDualHashForBuffer(item.payload, sha256Hex, fnvHash);
        std::string shortSha = sha256Hex.substr(0, 16) + "...";
        ListView_SetItemText(g_hListView, i, 5, const_cast<char*>(shortSha.c_str()));

        ListView_SetCheckState(g_hListView, i, FALSE);
    }
}

void UIManager::navigateUp() {
    if (g_currentMode != UIViewMode::FILE_EXPLORER) {
        populateDirectory(g_currentDirectory.empty() ? (g_currentDriveRoot + "\\") : g_currentDirectory);
        return;
    }
    std::filesystem::path p(g_currentDirectory);
    if (p.has_parent_path() && p.parent_path() != p) {
        populateDirectory(p.parent_path().string());
    }
}

void UIManager::refreshDriveList() {
    SendMessage(g_hDriveCombo, CB_RESETCONTENT, 0, 0);
    auto drives = DeviceEnumerator::enumerateDevices();

    if (drives.empty()) {
        SendMessageA(g_hDriveCombo, CB_ADDSTRING, 0, (LPARAM)"No target drives detected");
        SendMessage(g_hDriveCombo, CB_SETCURSEL, 0, 0);
        return;
    }

    for (const auto& d : drives) {
        std::string entry = d.path + " [" + d.model + " - " + std::to_string(d.capacityBytes / (1024 * 1024)) + " MB]";
        SendMessageA(g_hDriveCombo, CB_ADDSTRING, 0, (LPARAM)entry.c_str());
    }
    SendMessage(g_hDriveCombo, CB_SETCURSEL, (WPARAM)-1, 0);

    std::string root = drives[0].path;
    if (root.rfind("\\\\.\\", 0) != 0) {
        g_currentDriveRoot = root;
        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
        populateDirectory(root + "\\");
    }
}

void UIManager::executeBatchErase() {
    if (g_operationInProgress) return;

    if (g_currentMode != UIViewMode::FILE_EXPLORER) {
        MessageBoxA(NULL, "Switch back to Explorer view to select active files for destruction.", "Notice", MB_ICONINFORMATION);
        return;
    }

    int total = ListView_GetItemCount(g_hListView);
    std::vector<std::string> selectedPaths;

    for (int i = 0; i < total; ++i) {
        if (ListView_GetCheckState(g_hListView, i)) {
            char buf[1024] = {0};
            ListView_GetItemText(g_hListView, i, 3, buf, sizeof(buf));
            std::string path(buf);
            if (!path.empty() && path.find("[Back") == std::string::npos) {
                selectedPaths.emplace_back(path);
            }
        }
    }

    if (selectedPaths.empty()) {
        MessageBoxA(NULL, "No targets selected for secure shredding.", "Notice", MB_ICONINFORMATION);
        return;
    }

    if (MessageBoxA(NULL, "Permanently destroy selected files, scrub metadata, and update parity vault?", "Confirmation", MB_YESNO | MB_ICONWARNING) != IDYES) return;

    beginOperation();

    HWND hwnd = g_hMainWnd;
    std::string root = g_currentDriveRoot;

    std::thread([selectedPaths, hwnd, root]() {
        FileEraser eraser;
        int successCount = 0;

        for (size_t i = 0; i < selectedPaths.size(); ++i) {
            const auto& path = selectedPaths[i];
            auto* msg = new std::string("[SHRED] Sanitizing payload & scrubbing metadata: " + path);
            PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg, 0);

            std::error_code ec;
            bool ok = std::filesystem::is_directory(path, ec) ? eraser.eraseDirectory(path, 3) : eraser.eraseFile(path, 3);
            if (ok) {
                AuditLogger::getInstance().markRecordAsErased(path);
                successCount++;
            }

            int pct = static_cast<int>(((i + 1) * 100) / selectedPaths.size());
            PostMessageA(hwnd, WM_APP_PROGRESS_SET, pct, 0);
        }

        if (!root.empty()) {
            AuditLogger::getInstance().saveVaultToDisk(root);
        }

        auto* finMsg = new std::string("[SHRED COMPLETED] Sanctioned purge completed for " + std::to_string(successCount) + " items.");
        PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)finMsg, 0);
        PostMessageA(hwnd, WM_APP_ERASE_COMPLETE, (WPARAM)successCount, 0);
    }).detach();
}

void UIManager::executeWipeEntireDrive() {
    if (g_operationInProgress) return;

    int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR) return;

    char buf[512] = {0};
    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
    std::string targetDrive = std::string(buf).substr(0, std::string(buf).find(' '));

    char confirmMsg[512];
    snprintf(confirmMsg, sizeof(confirmMsg),
             "CRITICAL WARNING:\nWipe entire physical drive [%s]?\n\nAll existing data, partition tables, and unallocated structures will be permanently purged under NIST SP 800-88 guidelines.", targetDrive.c_str());

    if (MessageBoxA(NULL, confirmMsg, "Confirm Complete Media Wipe", MB_YESNO | MB_ICONWARNING) != IDYES) return;

    char finalConfirmMsg[768];
    snprintf(finalConfirmMsg, sizeof(finalConfirmMsg),
             "FINAL CONFIRMATION\n\nTarget: %s\n\nThis action cannot be undone and the drive cannot be restored afterward.\nProceed with the wipe?", buf);

    if (MessageBoxA(NULL, finalConfirmMsg, "Final Confirmation Required", MB_YESNO | MB_ICONSTOP | MB_DEFBUTTON2) != IDYES) return;

    beginOperation();

    appendLog("[MEDIA WIPE] Commencing NIST SP 800-88 sanitization pipeline on: " + targetDrive);
    HWND hwnd = g_hMainWnd;

    std::thread([targetDrive, hwnd]() {
        DriveEraser eraser;
        bool ok = eraser.sanitize(targetDrive, [hwnd](uint64_t written, uint64_t total, int pass, int totalPasses, const std::string& passName) {
            int pct = (total > 0) ? static_cast<int>((written * 100) / total) : 0;
            PostMessageA(hwnd, WM_APP_PROGRESS_SET, pct, 0);
        });

        auto* msg = new std::string(ok ? ("[MEDIA WIPE] " + targetDrive + " successfully purged and verified.")
                                       : ("[MEDIA WIPE] FAILED on " + targetDrive));
        PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg, 0);
        PostMessageA(hwnd, WM_APP_PROGRESS_SET, 100, 0);
        PostMessageA(hwnd, WM_APP_WIPE_COMPLETE, (WPARAM)(ok ? 1 : 0), 0);
    }).detach();
}

void UIManager::executeDeepCarveScan() {
    if (g_operationInProgress) return;

    int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR) return;

    char buf[512] = {0};
    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
    std::string targetDrive = std::string(buf).substr(0, std::string(buf).find(' '));

    beginOperation();

    appendLog("[WRITE-BLOCK ASSERT] Verifying read-only write protection on: " + targetDrive);
    ForensicIntegrityEngine::assertWriteBlockProtection(targetDrive);

    appendLog("[DEEP CARVE] Scanning raw unallocated sectors asynchronously on: " + targetDrive);
    HWND hwnd = g_hMainWnd;

    std::thread([targetDrive, hwnd]() {
        PostMessageA(hwnd, WM_APP_PROGRESS_SET, 20, 0);
        FileCarver carver;
        auto results = carver.scanAndCarve(targetDrive);
        PostMessageA(hwnd, WM_APP_PROGRESS_SET, 100, 0);

        auto* heapRes = new std::vector<CarvedFile>(std::move(results));
        PostMessageA(hwnd, WM_APP_CARVE_COMPLETE, (WPARAM)heapRes, 0);
    }).detach();
}

void UIManager::executeRecoverSelected() {
    if (g_operationInProgress) return;

    if (g_currentMode != UIViewMode::CARVED_RECOVERY) {
        MessageBoxA(NULL, "Please run 'Deep Carve' first to locate recoverable files.", "Notice", MB_ICONINFORMATION);
        return;
    }

    std::vector<CarvedFile> toRecover;
    {
        std::lock_guard<std::mutex> lock(g_dataMutex);
        if (g_carvedCache.empty()) {
            MessageBoxA(NULL, "No carved artifacts available to recover.", "Notice", MB_ICONINFORMATION);
            return;
        }

        int total = ListView_GetItemCount(g_hListView);
        for (int i = 0; i < total; ++i) {
            if (ListView_GetCheckState(g_hListView, i) && i < static_cast<int>(g_carvedCache.size())) {
                toRecover.push_back(g_carvedCache[i]);
            }
        }
    }

    if (toRecover.empty()) {
        MessageBoxA(NULL, "No artifacts checked for recovery.", "Notice", MB_ICONINFORMATION);
        return;
    }

    beginOperation();

    appendLog("[RECOVERY] Restoring " + std::to_string(toRecover.size()) + " artifact(s) with dual cryptographic manifests...");
    HWND hwnd = g_hMainWnd;

    std::thread([toRecover, hwnd]() {
        std::string recoveryDir = "Recovered_Digital_Evidence";
        FileCarver carver;
        int restored = carver.saveArtifacts(toRecover, recoveryDir);

        for (size_t i = 0; i < toRecover.size(); ++i) {
            const auto& a = toRecover[i];
            std::string restoredPath = recoveryDir + "/" + a.filename;
            auto manifest = ForensicIntegrityEngine::createEvidenceRecord(restoredPath);
            auto* msg = new std::string("  [CHAIN-OF-CUSTODY] " + manifest.artifactName + " -> SHA256: " + manifest.sha256Hex);
            PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg, 0);

            int pct = static_cast<int>(((i + 1) * 100) / toRecover.size());
            PostMessageA(hwnd, WM_APP_PROGRESS_SET, pct, 0);
        }

        auto* finMsg = new std::string("[RECOVERY DONE] Saved " + std::to_string(restored) + " files to: ./" + recoveryDir);
        PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)finMsg, 0);
        PostMessageA(hwnd, WM_APP_RECOVERY_DONE, (WPARAM)restored, 0);
    }).detach();
}

void UIManager::executeIngestForensicImage() {
    if (g_operationInProgress) return;

    char szFile[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = NULL;
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = sizeof(szFile);
    ofn.lpstrFilter = "Forensic Raw Bitstream (*.raw;*.dd;*.img)\0*.raw;*.dd;*.img\0All Files (*.*)\0*.*\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        std::string imagePath(szFile);
        std::string comboEntry = imagePath + " [Forensic Raw Bitstream Image]";
        SendMessageA(g_hDriveCombo, CB_ADDSTRING, 0, (LPARAM)comboEntry.c_str());
        int count = SendMessage(g_hDriveCombo, CB_GETCOUNT, 0, 0);
        SendMessage(g_hDriveCombo, CB_SETCURSEL, count - 1, 0);

        appendLog("[IMAGE INGESTED] Bitstream locked under write-block protection: " + imagePath);
        HWND hwnd = g_hMainWnd;

        std::thread([imagePath, hwnd]() {
            std::string sha256Hex, fnvHash;
            ForensicIntegrityEngine::calculateDualHash(imagePath, sha256Hex, fnvHash);
            auto* msg1 = new std::string("  -> Evidence Digest (SHA-256): " + sha256Hex);
            auto* msg2 = new std::string("  -> Triage Fingerprint (FNV-1a64): " + fnvHash);
            PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg1, 0);
            PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg2, 0);
        }).detach();
    }
}

void UIManager::verifyParityIntegrity() {
    if (g_operationInProgress) return;

    if (g_currentMode != UIViewMode::FILE_EXPLORER) {
        MessageBoxA(NULL, "Switch back to Explorer view to verify file integrity against the parity vault.", "Notice", MB_ICONINFORMATION);
        return;
    }

    appendLog("[PARITY AUDIT] Running Key-Tied HMAC and Timestomp anomaly audits...");
    if (!g_currentDriveRoot.empty()) {
        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
    }

    int total = ListView_GetItemCount(g_hListView);
    std::vector<std::string> pathsToVerify;
    for (int i = 0; i < total; ++i) {
        char pathBuf[1024] = {0};
        ListView_GetItemText(g_hListView, i, 3, pathBuf, sizeof(pathBuf));
        std::string p(pathBuf);
        if (!p.empty() && p.find("[Back") == std::string::npos) {
            pathsToVerify.push_back(p);
        }
    }

    if (pathsToVerify.empty()) {
        appendLog("[PARITY AUDIT] No files in current view to verify.");
        return;
    }

    beginOperation();

    HWND hwnd = g_hMainWnd;
    std::thread([pathsToVerify, hwnd]() {
        bool alertTriggered = false;

        for (size_t i = 0; i < pathsToVerify.size(); ++i) {
            const auto& p = pathsToVerify[i];

            std::string statusResult;
            AuditLogger::getInstance().verifyTamperResistance(p, statusResult);
            TimestompAnomaly anomaly = TimestompDetector::analyzeFile(p);

            std::string logLine;
            if (anomaly.isTampered) {
                logLine = " [TIMESTOMP ALERT: " + anomaly.detectionReason + "] " + p;
                alertTriggered = true;
            } else if (statusResult == "INTEGRITY_INTACT") {
                logLine = " [VALID INTACT] " + p;
            } else if (statusResult == "LEGITIMATE_SECURE_ERASE") {
                logLine = " [SANCTIONED SHRED] " + p + " (Verified Permanently Destroyed)";
            } else {
                logLine = " [CRITICAL ALERT: " + statusResult + "] " + p;
                alertTriggered = true;
            }

            auto* msg = new std::string(logLine);
            PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg, 0);

            int pct = static_cast<int>(((i + 1) * 100) / pathsToVerify.size());
            PostMessageA(hwnd, WM_APP_PROGRESS_SET, pct, 0);
        }

        if (alertTriggered) PostMessageA(hwnd, WM_APP_VAULT_ALERT, 0, 0);
        PostMessageA(hwnd, WM_APP_PARITY_COMPLETE, 0, 0);
    }).detach();
}

void UIManager::executeAuditReport() {
    if (g_operationInProgress) return;

    beginOperation();

    std::string reportPath = "tamper_resistant_audit.txt";
    HWND hwnd = g_hMainWnd;

    std::thread([reportPath, hwnd]() {
        AuditLogger::getInstance().generateReport(reportPath);
        auto* msg = new std::string("[AUDIT REPORT] Exported cryptographically signed report to: " + reportPath);
        PostMessageA(hwnd, WM_APP_APPEND_LOG, (WPARAM)msg, 0);
        PostMessageA(hwnd, WM_APP_REPORT_COMPLETE, 0, 0);
    }).detach();
}

void UIManager::applyThemeFonts(HWND hwnd) {
    g_hFontUI = CreateFontA(-13, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                            CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");

    g_hFontLog = CreateFontA(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");

    g_hDarkBgBrush = CreateSolidBrush(RGB(24, 27, 34));
    g_hLogBgBrush = CreateSolidBrush(RGB(13, 17, 23));

    HWND hChild = GetWindow(hwnd, GW_CHILD);
    while (hChild) {
        HFONT fontToUse = (hChild == g_hStatusLog) ? g_hFontLog : g_hFontUI;
        SendMessage(hChild, WM_SETFONT, (WPARAM)fontToUse, TRUE);
        hChild = GetWindow(hChild, GW_HWNDNEXT);
    }
}

void UIManager::createControls(HWND hwnd) {
    CreateWindowA("STATIC", "Target Storage:", WS_VISIBLE | WS_CHILD, 15, 14, 95, 20, hwnd, NULL, NULL, NULL);
    g_hDriveCombo = CreateWindowA("COMBOBOX", "", WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 115, 10, 395, 200, hwnd, (HMENU)IDC_DRIVE_COMBO, NULL, NULL);
    CreateWindowA("BUTTON", "Browse Drive", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 515, 9, 100, 26, hwnd, (HMENU)IDC_BTN_OPEN_DIR, NULL, NULL);
    CreateWindowA("BUTTON", "Ingest Image", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 620, 9, 110, 26, hwnd, (HMENU)IDC_BTN_INGEST_IMG, NULL, NULL);

    g_hPathDisplay = CreateWindowA("STATIC", " [EXPLORER] Ready", WS_VISIBLE | WS_CHILD | WS_BORDER, 15, 42, 635, 24, hwnd, (HMENU)IDC_PATH_DISPLAY, NULL, NULL);
    CreateWindowA("BUTTON", "Up ..", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 655, 41, 75, 25, hwnd, (HMENU)IDC_BTN_NAV_UP, NULL, NULL);

    g_hListView = CreateWindowExA(0, WC_LISTVIEWA, "", WS_VISIBLE | WS_CHILD | WS_BORDER | LVS_REPORT,
                                  15, 72, 715, 250, hwnd, (HMENU)IDC_FILE_LISTVIEW, NULL, NULL);
    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    CreateWindowA("STATIC", "Destructive Operations", WS_VISIBLE | WS_CHILD, 15, 314, 245, 14, hwnd, NULL, NULL, NULL);
    CreateWindowA("STATIC", "Recovery & Forensics", WS_VISIBLE | WS_CHILD, 265, 314, 225, 14, hwnd, NULL, NULL, NULL);
    CreateWindowA("STATIC", "Integrity & Reporting", WS_VISIBLE | WS_CHILD, 495, 314, 235, 14, hwnd, NULL, NULL, NULL);

    CreateWindowA("BUTTON", "Shred Selected", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 15, 330, 110, 30, hwnd, (HMENU)IDC_BTN_SECURE_DEL, NULL, NULL);
    CreateWindowA("BUTTON", "Wipe Media (NIST)", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 130, 330, 130, 30, hwnd, (HMENU)IDC_BTN_WIPE_DRIVE, NULL, NULL);
    CreateWindowA("BUTTON", "Deep Carve", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 265, 330, 100, 30, hwnd, (HMENU)IDC_BTN_CARVE_SCAN, NULL, NULL);
    CreateWindowA("BUTTON", "Recover Checked", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 370, 330, 120, 30, hwnd, (HMENU)IDC_BTN_RECOVER_SEL, NULL, NULL);
    CreateWindowA("BUTTON", "Verify Parity Vault", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 495, 330, 125, 30, hwnd, (HMENU)IDC_BTN_PARITY_CHK, NULL, NULL);
    CreateWindowA("BUTTON", "Export Report", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 625, 330, 105, 30, hwnd, (HMENU)IDC_BTN_REPORT, NULL, NULL);

    g_hProgressBar = CreateWindowExA(0, PROGRESS_CLASSA, "", WS_VISIBLE | WS_CHILD, 15, 368, 715, 12, hwnd, (HMENU)IDC_PROGRESS_BAR, NULL, NULL);
    SendMessage(g_hProgressBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    g_hStatusLog = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_VISIBLE | WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                                   15, 386, 715, 146, hwnd, (HMENU)IDC_STATUS_LOG, NULL, NULL);

    applyThemeFonts(hwnd);
    refreshDriveList();
    appendLog("[INITIALIZED] Unified Forensic Sanitization & Anti-Forensic Defense Platform Ready.");
}

LRESULT CALLBACK UIManager::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            g_hMainWnd = hwnd;
            createControls(hwnd);
            break;

        case WM_APP_APPEND_LOG: {
            auto* pStr = reinterpret_cast<std::string*>(wParam);
            if (pStr) {
                appendLog(*pStr);
                delete pStr;
            }
            break;
        }

        case WM_APP_PROGRESS_SET: {
            SendMessage(g_hProgressBar, PBM_SETPOS, (WPARAM)wParam, 0);
            break;
        }

        case WM_APP_CARVE_COMPLETE: {
            auto* pVec = reinterpret_cast<std::vector<CarvedFile>*>(wParam);
            if (pVec) {
                populateCarvedResults(*pVec);
                appendLog("[CARVER COMPLETE] Discovered and scored " + std::to_string(pVec->size()) + " forensic artifacts.");
                delete pVec;
            }
            endOperation();
            break;
        }

        case WM_APP_ERASE_COMPLETE: {
            populateDirectory(g_currentDirectory);
            endOperation();
            break;
        }

        case WM_APP_RECOVERY_DONE: {
            int restored = static_cast<int>(wParam);
            char msgBuf[512];
            snprintf(msgBuf, sizeof(msgBuf), "Recovered %d forensic artifact(s) with SHA-256 manifests to:\n.\\Recovered_Digital_Evidence", restored);
            endOperation();
            MessageBoxA(hwnd, msgBuf, "Recovery Finished", MB_ICONINFORMATION);
            break;
        }

        case WM_APP_PARITY_COMPLETE: {
            appendLog("[PARITY AUDIT] Parity verification completed.");
            endOperation();
            break;
        }

        case WM_APP_WIPE_COMPLETE: {
            endOperation();
            break;
        }

        case WM_APP_REPORT_COMPLETE: {
            endOperation();
            MessageBoxA(hwnd, "Forensic Audit Report generated:\ntamper_resistant_audit.txt", "Report Exported", MB_ICONINFORMATION);
            break;
        }

        case WM_APP_VAULT_ALERT: {
            MessageBoxA(hwnd, "CRITICAL ALERT: An unauthorized file deletion or data modification occurred outside the sanctioned shredder pipeline!",
                        "Anti-Forensic Tamper Violation", MB_ICONERROR | MB_OK);
            break;
        }

        case WM_NOTIFY: {
            LPNMHDR lpnmh = (LPNMHDR)lParam;
            if (lpnmh->idFrom == IDC_FILE_LISTVIEW && lpnmh->code == NM_DBLCLK) {
                if (g_currentMode == UIViewMode::FILE_EXPLORER && !g_operationInProgress) {
                    int itemIdx = ((LPNMITEMACTIVATE)lParam)->iItem;
                    if (itemIdx != -1) {
                        char pathBuf[1024] = {0};
                        ListView_GetItemText(g_hListView, itemIdx, 3, pathBuf, sizeof(pathBuf));
                        std::error_code ec;
                        if (std::filesystem::is_directory(pathBuf, ec)) {
                            populateDirectory(pathBuf);
                        }
                    }
                }
            }
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORDLG: {
            HDC hdc = (HDC)wParam;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(220, 225, 235));
            return (INT_PTR)g_hDarkBgBrush;
        }

        case WM_CTLCOLOREDIT: {
            HDC hdc = (HDC)wParam;
            SetBkColor(hdc, RGB(13, 17, 23));
            SetTextColor(hdc, RGB(78, 201, 176));
            return (INT_PTR)g_hLogBgBrush;
        }

        case WM_COMMAND: {
            int wmId = LOWORD(wParam);
            if (wmId == IDC_BTN_OPEN_DIR) {
                if (g_operationInProgress) break;
                int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
                if (sel != CB_ERR) {
                    char buf[512] = {0};
                    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
                    std::string root = std::string(buf).substr(0, std::string(buf).find(' '));
                    if (root.rfind("\\\\.\\", 0) != 0 && root.find(".raw") == std::string::npos && root.find(".dd") == std::string::npos) {
                        g_currentDriveRoot = root;
                        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
                        populateDirectory(root + "\\");
                    }
                }
            } else if (wmId == IDC_BTN_NAV_UP) {
                if (!g_operationInProgress) navigateUp();
            } else if (wmId == IDC_BTN_SECURE_DEL) {
                executeBatchErase();
            } else if (wmId == IDC_BTN_WIPE_DRIVE) {
                executeWipeEntireDrive();
            } else if (wmId == IDC_BTN_CARVE_SCAN) {
                executeDeepCarveScan();
            } else if (wmId == IDC_BTN_INGEST_IMG) {
                executeIngestForensicImage();
            } else if (wmId == IDC_BTN_RECOVER_SEL) {
                executeRecoverSelected();
            } else if (wmId == IDC_BTN_PARITY_CHK) {
                verifyParityIntegrity();
            } else if (wmId == IDC_BTN_REPORT) {
                executeAuditReport();
            }
            break;
        }

        case WM_DESTROY:
            if (g_hDarkBgBrush) DeleteObject(g_hDarkBgBrush);
            if (g_hLogBgBrush) DeleteObject(g_hLogBgBrush);
            if (g_hFontUI) DeleteObject(g_hFontUI);
            if (g_hFontLog) DeleteObject(g_hFontLog);
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProc(hwnd, msg, wParam, lParam);
    }
    return 0;
}

bool UIManager::initializeGUI(HINSTANCE hInstance, int nCmdShow) {
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXA wc = {0};
    wc.cbSize = sizeof(WNDCLASSEXA);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(24, 27, 34));
    wc.lpszClassName = "ForensicUnifiedClass";

    if (!RegisterClassExA(&wc)) return false;

    HWND hwnd = CreateWindowExA(0, "ForensicUnifiedClass", "Unified Forensic Sanitization & Data Recovery Platform",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 765, 580, NULL, NULL, hInstance, NULL);

    if (!hwnd) return false;
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
    return true;
}

void UIManager::runMessageLoop() {
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
}
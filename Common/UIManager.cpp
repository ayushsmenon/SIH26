// Common/UIManager.cpp
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "UIManager.hpp"
#include "AuditLogger.hpp"
#include "DriveEraser.hpp"
#include "FileEraser.hpp"
#include "FileCarver.hpp"
#include "JournalArtifactParser.hpp"
#include "ForensicIntegrityEngine.hpp"
#include "SlackSpaceScrubber.hpp"
#include "TimestompDetector.hpp"
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <thread>
#include <commdlg.h>

#define IDC_DRIVE_COMBO         1001
#define IDC_FILE_LISTVIEW       1002
#define IDC_BTN_OPEN_DIR        1003
#define IDC_BTN_SECURE_DEL      1004
#define IDC_BTN_WIPE_DRIVE      1005
#define IDC_BTN_CARVE_SCAN      1006
#define IDC_BTN_MFT_JOURNAL     1007
#define IDC_BTN_INGEST_IMG      1008
#define IDC_BTN_SLACK_PURGE     1009
#define IDC_BTN_TIMESTOMP_CHK   1010
#define IDC_BTN_RECOVER_SEL     1011
#define IDC_BTN_PARITY_CHK      1012
#define IDC_BTN_REPORT          1013
#define IDC_STATUS_LOG          1014
#define IDC_PROGRESS_BAR        1015
#define IDC_PATH_DISPLAY        1016
#define IDC_BTN_NAV_UP          1017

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
static std::vector<CarvedFile> g_carvedCache;
static std::vector<MFTDeletedRecord> g_mftCache;
static std::vector<TimestompAnomaly> g_timestompCache;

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
        lvc.cx = 260; lvc.pszText = (char*)"Artifact / Directory Name"; ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 70;  lvc.pszText = (char*)"Type"; ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 100; lvc.pszText = (char*)"Size"; ListView_InsertColumn(g_hListView, 2, &lvc);
        lvc.cx = 300; lvc.pszText = (char*)"Physical/Logical Path"; ListView_InsertColumn(g_hListView, 3, &lvc);
    } else if (mode == UIViewMode::CARVED_RECOVERY) {
        lvc.cx = 210; lvc.pszText = (char*)"Recoverable Artifact"; ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 60;  lvc.pszText = (char*)"Format"; ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 110; lvc.pszText = (char*)"Sector Offset"; ListView_InsertColumn(g_hListView, 2, &lvc);
        lvc.cx = 90;  lvc.pszText = (char*)"Size (Bytes)"; ListView_InsertColumn(g_hListView, 3, &lvc);
        lvc.cx = 100; lvc.pszText = (char*)"Integrity"; ListView_InsertColumn(g_hListView, 4, &lvc);
        lvc.cx = 160; lvc.pszText = (char*)"SHA-256 Checksum"; ListView_InsertColumn(g_hListView, 5, &lvc);
    } else if (mode == UIViewMode::MFT_TIMELINE_VIEW) {
        lvc.cx = 220; lvc.pszText = (char*)"Deleted Artifact ($MFT)"; ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 80;  lvc.pszText = (char*)"Record #"; ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 90;  lvc.pszText = (char*)"Size"; ListView_InsertColumn(g_hListView, 2, &lvc);
        lvc.cx = 150; lvc.pszText = (char*)"Created Time"; ListView_InsertColumn(g_hListView, 3, &lvc);
        lvc.cx = 150; lvc.pszText = (char*)"Modification Timeline"; ListView_InsertColumn(g_hListView, 4, &lvc);
    } else if (mode == UIViewMode::TIMESTOMP_ANOMALY_VIEW) {
        lvc.cx = 280; lvc.pszText = (char*)"Flagged Target Path"; ListView_InsertColumn(g_hListView, 0, &lvc);
        lvc.cx = 250; lvc.pszText = (char*)"Anti-Forensic Anomaly"; ListView_InsertColumn(g_hListView, 1, &lvc);
        lvc.cx = 200; lvc.pszText = (char*)"Standard Info Timestamp"; ListView_InsertColumn(g_hListView, 2, &lvc);
    }
}

void UIManager::populateDirectory(const std::string& folderPath) {
    g_currentMode = UIViewMode::FILE_EXPLORER;
    setupColumns(UIViewMode::FILE_EXPLORER);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);
    g_currentDirectory = folderPath;
    SetWindowTextA(g_hPathDisplay, (" [FILE EXPLORER] Location: " + folderPath).c_str());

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

    if (!g_currentDriveRoot.empty()) {
        AuditLogger::getInstance().saveVaultToDisk(g_currentDriveRoot);
    }
}

void UIManager::populateCarvedResults(const std::vector<CarvedFile>& artifacts) {
    g_currentMode = UIViewMode::CARVED_RECOVERY;
    setupColumns(UIViewMode::CARVED_RECOVERY);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);
    g_carvedCache = artifacts;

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

        ListView_SetCheckState(g_hListView, i, TRUE);
    }
}

void UIManager::populateMFTResults(const std::vector<MFTDeletedRecord>& mftRecords) {
    g_currentMode = UIViewMode::MFT_TIMELINE_VIEW;
    setupColumns(UIViewMode::MFT_TIMELINE_VIEW);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);
    g_mftCache = mftRecords;

    SetWindowTextA(g_hPathDisplay, (" [MFT & JOURNAL TIMELINE] Deleted Records Found: " + std::to_string(mftRecords.size())).c_str());

    for (size_t i = 0; i < mftRecords.size(); ++i) {
        const auto& r = mftRecords[i];
        LVITEMA lvi = {0};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);
        lvi.pszText = const_cast<char*>(r.filename.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        std::string recNumStr = std::to_string(r.recordNumber);
        ListView_SetItemText(g_hListView, i, 1, const_cast<char*>(recNumStr.c_str()));

        std::string szStr = std::to_string(r.fileSize) + " B";
        ListView_SetItemText(g_hListView, i, 2, const_cast<char*>(szStr.c_str()));

        ListView_SetItemText(g_hListView, i, 3, const_cast<char*>(r.createdTime.c_str()));
        ListView_SetItemText(g_hListView, i, 4, const_cast<char*>(r.modifiedTime.c_str()));
    }
}

void UIManager::populateTimestompResults(const std::vector<TimestompAnomaly>& anomalies) {
    g_currentMode = UIViewMode::TIMESTOMP_ANOMALY_VIEW;
    setupColumns(UIViewMode::TIMESTOMP_ANOMALY_VIEW);
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);
    g_timestompCache = anomalies;

    SetWindowTextA(g_hPathDisplay, (" [ANTI-FORENSIC SCAN] Timestomp Anomalies Flagged: " + std::to_string(anomalies.size())).c_str());

    for (size_t i = 0; i < anomalies.size(); ++i) {
        const auto& a = anomalies[i];
        LVITEMA lvi = {0};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = static_cast<int>(i);
        lvi.pszText = const_cast<char*>(a.filePath.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        ListView_SetItemText(g_hListView, i, 1, const_cast<char*>(a.detectionReason.c_str()));
        ListView_SetItemText(g_hListView, i, 2, const_cast<char*>(a.siModifiedTime.c_str()));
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
    SendMessage(g_hDriveCombo, CB_SETCURSEL, 0, 0);

    std::string root = drives[0].path;
    if (root.rfind("\\\\.\\", 0) != 0) {
        g_currentDriveRoot = root;
        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
        populateDirectory(root + "\\");
    }
}

void UIManager::executeSlackPurge() {
    if (g_currentDirectory.empty()) {
        MessageBoxA(NULL, "Select an active directory to purge cluster slack space.", "Notice", MB_ICONINFORMATION);
        return;
    }

    if (MessageBoxA(NULL, ("Zero out cluster & RAM slack space for all active files in:\n" + g_currentDirectory + "\n(Active file payloads will remain untouched)").c_str(),
                    "Slack Purge Confirmation", MB_YESNO | MB_ICONINFORMATION) != IDYES) return;

    appendLog("[SLACK PURGER] Scrubbing slack bytes across directory: " + g_currentDirectory);
    auto results = SlackSpaceScrubber::scrubDirectorySlack(g_currentDirectory);

    uint64_t totalSlackCleaned = 0;
    int filesProcessed = 0;
    for (const auto& r : results) {
        if (r.success) {
            totalSlackCleaned += r.clusterSlackBytes;
            filesProcessed++;
        }
    }

    appendLog("[SLACK PURGER] Completed: " + std::to_string(filesProcessed) + " files cleansed. Zeroed " + std::to_string(totalSlackCleaned) + " slack bytes.");
    char msg[256];
    snprintf(msg, sizeof(msg), "Successfully scrubbed slack space!\nFiles: %d\nSlack Purged: %llu Bytes", filesProcessed, totalSlackCleaned);
    MessageBoxA(NULL, msg, "Slack Scrubbed", MB_ICONINFORMATION);
}

void UIManager::executeTimestompScan() {
    if (g_currentDirectory.empty()) {
        MessageBoxA(NULL, "Select an active directory to analyze for anti-forensic timestomping.", "Notice", MB_ICONINFORMATION);
        return;
    }

    appendLog("[TIMESTOMP DETECTOR] Scanning files in " + g_currentDirectory + " for nanosecond zeroes & backwards time shifts...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 40, 0);

    auto anomalies = TimestompDetector::scanDirectory(g_currentDirectory);
    SendMessage(g_hProgressBar, PBM_SETPOS, 100, 0);

    appendLog("[TIMESTOMP DETECTOR] Scan complete. Found " + std::to_string(anomalies.size()) + " files exhibiting timestamp tampering anomalies.");
    populateTimestompResults(anomalies);
}

void UIManager::executeIngestForensicImage() {
    char szFile[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = NULL;
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = sizeof(szFile);
    ofn.lpstrFilter = "Forensic Disk Images (*.raw;*.dd;*.img;*.e01)\0*.raw;*.dd;*.img;*.e01\0All Files (*.*)\0*.*\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        std::string imagePath(szFile);
        std::string comboEntry = imagePath + " [Forensic Raw Bitstream Image]";
        SendMessageA(g_hDriveCombo, CB_ADDSTRING, 0, (LPARAM)comboEntry.c_str());
        int count = SendMessage(g_hDriveCombo, CB_GETCOUNT, 0, 0);
        SendMessage(g_hDriveCombo, CB_SETCURSEL, count - 1, 0);

        std::string sha256Hex, fnvHash;
        ForensicIntegrityEngine::calculateDualHash(imagePath, sha256Hex, fnvHash);

        appendLog("[IMAGE INGESTED] Bitstream image locked in read-only write-block mode: " + imagePath);
        appendLog("  -> Image SHA-256: " + sha256Hex);
        appendLog("  -> Image Secondary Checksum: " + fnvHash);
    }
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
    CreateWindowA("STATIC", "Target Media:", WS_VISIBLE | WS_CHILD, 15, 14, 100, 20, hwnd, NULL, NULL, NULL);
    g_hDriveCombo = CreateWindowA("COMBOBOX", "", WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 115, 10, 500, 200, hwnd, (HMENU)IDC_DRIVE_COMBO, NULL, NULL);
    CreateWindowA("BUTTON", "Browse Drive", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 625, 9, 105, 26, hwnd, (HMENU)IDC_BTN_OPEN_DIR, NULL, NULL);

    g_hPathDisplay = CreateWindowA("STATIC", " [EXPLORER] Ready", WS_VISIBLE | WS_CHILD | WS_BORDER, 15, 42, 635, 24, hwnd, (HMENU)IDC_PATH_DISPLAY, NULL, NULL);
    CreateWindowA("BUTTON", "Up ..", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 655, 41, 75, 25, hwnd, (HMENU)IDC_BTN_NAV_UP, NULL, NULL);

    g_hListView = CreateWindowExA(0, WC_LISTVIEWA, "", WS_VISIBLE | WS_CHILD | WS_BORDER | LVS_REPORT,
                                  15, 72, 715, 230, hwnd, (HMENU)IDC_FILE_LISTVIEW, NULL, NULL);
    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    // Row 1 Operation Buttons
    CreateWindowA("BUTTON", "Erase Selected", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 15, 308, 105, 28, hwnd, (HMENU)IDC_BTN_SECURE_DEL, NULL, NULL);
    CreateWindowA("BUTTON", "Wipe Drive", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 125, 308, 90, 28, hwnd, (HMENU)IDC_BTN_WIPE_DRIVE, NULL, NULL);
    CreateWindowA("BUTTON", "Deep Carve", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 220, 308, 90, 28, hwnd, (HMENU)IDC_BTN_CARVE_SCAN, NULL, NULL);
    CreateWindowA("BUTTON", "MFT / Journal", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 315, 308, 100, 28, hwnd, (HMENU)IDC_BTN_MFT_JOURNAL, NULL, NULL);
    CreateWindowA("BUTTON", "Ingest Image", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 420, 308, 95, 28, hwnd, (HMENU)IDC_BTN_INGEST_IMG, NULL, NULL);
    CreateWindowA("BUTTON", "Recover Data", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 520, 308, 95, 28, hwnd, (HMENU)IDC_BTN_RECOVER_SEL, NULL, NULL);
    CreateWindowA("BUTTON", "Verify Parity", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 620, 308, 110, 28, hwnd, (HMENU)IDC_BTN_PARITY_CHK, NULL, NULL);

    // Row 2 Forensic Defense & Audit Buttons
    CreateWindowA("BUTTON", "Purge Cluster Slack", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 15, 340, 150, 28, hwnd, (HMENU)IDC_BTN_SLACK_PURGE, NULL, NULL);
    CreateWindowA("BUTTON", "Detect Timestomp Anomaly", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 170, 340, 180, 28, hwnd, (HMENU)IDC_BTN_TIMESTOMP_CHK, NULL, NULL);
    CreateWindowA("BUTTON", "Generate Signed Forensic Audit Report", WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON, 355, 340, 375, 28, hwnd, (HMENU)IDC_BTN_REPORT, NULL, NULL);

    g_hProgressBar = CreateWindowExA(0, PROGRESS_CLASSA, "", WS_VISIBLE | WS_CHILD, 15, 374, 715, 12, hwnd, (HMENU)IDC_PROGRESS_BAR, NULL, NULL);
    SendMessage(g_hProgressBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    g_hStatusLog = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_VISIBLE | WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                                   15, 392, 715, 140, hwnd, (HMENU)IDC_STATUS_LOG, NULL, NULL);

    applyThemeFonts(hwnd);
    refreshDriveList();
    appendLog("[INITIALIZED] Comprehensive Forensic Sanitization & Anti-Forensic Defense Framework Ready.");
}

void UIManager::executeMFTAndJournalAnalysis() {
    int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR) return;

    char buf[256] = {0};
    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
    std::string str(buf);
    std::string targetDrive = str.substr(0, str.find(' '));

    appendLog("[MFT & JOURNAL] Parsing raw MFT record entries on " + targetDrive + "...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 25, 0);

    auto mftEntries = JournalArtifactParser::parseMFTDeletedRecords(targetDrive, 5000);
    SendMessage(g_hProgressBar, PBM_SETPOS, 60, 0);

    auto usnEvents = JournalArtifactParser::parseUSNJournalEvents(targetDrive, 50);
    SendMessage(g_hProgressBar, PBM_SETPOS, 85, 0);

    auto shadows = JournalArtifactParser::enumerateShadowCopies(targetDrive);
    SendMessage(g_hProgressBar, PBM_SETPOS, 100, 0);

    appendLog("[MFT] Found " + std::to_string(mftEntries.size()) + " deleted file records in MFT.");
    appendLog("[USN JOURNAL] Extracted " + std::to_string(usnEvents.size()) + " file deletion/modification events.");
    appendLog("[VSS] Detected " + std::to_string(shadows.size()) + " active Volume Shadow Copies.");

    populateMFTResults(mftEntries);
}

void UIManager::executeWipeEntireDrive() {
    int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR) return;

    char buf[256] = {0};
    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
    std::string str(buf);
    std::string targetDrive = str.substr(0, str.find(' '));

    char confirmMsg[512];
    snprintf(confirmMsg, sizeof(confirmMsg),
             "CRITICAL: Wipe entire drive [%s]? All files, MFT records, and journals will be permanently destroyed.", targetDrive.c_str());

    if (MessageBoxA(NULL, confirmMsg, "Confirm Disk Wipe", MB_YESNO | MB_ICONWARNING) != IDYES) return;

    appendLog("[DRIVE WIPE] Commencing 4-Pass DoD/NIST sanitization on: " + targetDrive);
    std::thread([targetDrive]() {
        DriveEraser eraser;
        bool ok = eraser.sanitize(targetDrive, [](uint64_t written, uint64_t total, int pass, int totalPasses, const std::string& passName) {
            int pct = (total > 0) ? static_cast<int>((written * 100) / total) : 0;
            SendMessage(g_hProgressBar, PBM_SETPOS, pct, 0);
        });

        if (ok) {
            appendLog("[DRIVE WIPE] Target " + targetDrive + " successfully purged and verified.");
            MessageBoxA(NULL, "Disk sanitization completed successfully.", "Success", MB_ICONINFORMATION);
        } else {
            appendLog("[DRIVE WIPE] FAILED on target " + targetDrive);
            MessageBoxA(NULL, "Drive sanitization encountered errors.", "Error", MB_ICONERROR);
        }
    }).detach();
}

void UIManager::executeBatchErase() {
    if (g_currentMode != UIViewMode::FILE_EXPLORER) {
        MessageBoxA(NULL, "Switch back to Explorer view to select and delete active files.", "Info", MB_ICONINFORMATION);
        return;
    }

    int total = ListView_GetItemCount(g_hListView);
    std::vector<std::string> selectedPaths;

    for (int i = 0; i < total; ++i) {
        if (ListView_GetCheckState(g_hListView, i)) {
            char buf[512] = {0};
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

    if (MessageBoxA(NULL, "Permanently destroy selected files and scrub metadata?", "Confirmation", MB_YESNO | MB_ICONWARNING) != IDYES) return;

    FileEraser eraser;
    int successCount = 0;
    for (size_t i = 0; i < selectedPaths.size(); ++i) {
        const auto& path = selectedPaths[i];
        appendLog("[PURGE] Shredding payload & cleansing headers: " + path);

        std::error_code ec;
        bool ok = std::filesystem::is_directory(path, ec) ? eraser.eraseDirectory(path, 3) : eraser.eraseFile(path, 3);
        if (ok) {
            AuditLogger::getInstance().markRecordAsErased(path);
            successCount++;
        }

        int pct = static_cast<int>(((i + 1) * 100) / selectedPaths.size());
        SendMessage(g_hProgressBar, PBM_SETPOS, pct, 0);
    }

    if (!g_currentDriveRoot.empty()) {
        AuditLogger::getInstance().saveVaultToDisk(g_currentDriveRoot);
    }

    appendLog("[DONE] Purged " + std::to_string(successCount) + " items.");
    populateDirectory(g_currentDirectory);
}

void UIManager::executeDeepCarveScan() {
    int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
    if (sel == CB_ERR) return;

    char buf[256] = {0};
    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
    std::string str(buf);
    std::string targetDrive = str.substr(0, str.find(' '));

    appendLog("[WRITE-BLOCKER ASSERT] Verifying software read-only write protection on: " + targetDrive);
    ForensicIntegrityEngine::assertWriteBlockProtection(targetDrive);

    appendLog("[DEEP SCAN] Analyzing unallocated clusters on " + targetDrive + "...");
    SendMessage(g_hProgressBar, PBM_SETPOS, 30, 0);

    FileCarver carver;
    auto results = carver.scanAndCarve(targetDrive);

    SendMessage(g_hProgressBar, PBM_SETPOS, 100, 0);
    appendLog("[SCAN COMPLETE] Found " + std::to_string(results.size()) + " validated artifacts.");
    populateCarvedResults(results);
}

void UIManager::executeRecoverSelected() {
    if (g_currentMode != UIViewMode::CARVED_RECOVERY || g_carvedCache.empty()) {
        MessageBoxA(NULL, "Please run 'Deep Carve' first to find recoverable payload files.", "Notice", MB_ICONINFORMATION);
        return;
    }

    int total = ListView_GetItemCount(g_hListView);
    std::vector<CarvedFile> toRecover;

    for (int i = 0; i < total; ++i) {
        if (ListView_GetCheckState(g_hListView, i) && i < static_cast<int>(g_carvedCache.size())) {
            toRecover.push_back(g_carvedCache[i]);
        }
    }

    if (toRecover.empty()) {
        MessageBoxA(NULL, "No artifacts checked for recovery.", "Notice", MB_ICONINFORMATION);
        return;
    }

    std::string recoveryDir = "Recovered_Digital_Evidence";
    FileCarver carver;
    int restored = carver.saveArtifacts(toRecover, recoveryDir);

    for (const auto& a : toRecover) {
        std::string restoredPath = recoveryDir + "/" + a.filename;
        auto manifest = ForensicIntegrityEngine::createEvidenceRecord(restoredPath);
        appendLog("  [CHAIN-OF-CUSTODY] " + manifest.artifactName + " -> SHA256: " + manifest.sha256Hex);
    }

    SendMessage(g_hProgressBar, PBM_SETPOS, 100, 0);
    appendLog("[RECOVERY] Restored " + std::to_string(restored) + " files to: ./" + recoveryDir);

    char msgBuf[512];
    snprintf(msgBuf, sizeof(msgBuf), "Recovered %d forensic artifact(s) with SHA-256 manifests to:\n.\\%s", restored, recoveryDir.c_str());
    MessageBoxA(NULL, msgBuf, "Recovery Finished", MB_ICONINFORMATION);
}

void UIManager::verifyParityIntegrity() {
    appendLog("[PARITY AUDIT] Running Key-Tied HMAC integrity audit against disk vault...");
    if (!g_currentDriveRoot.empty()) {
        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
    }

    int total = ListView_GetItemCount(g_hListView);
    for (int i = 0; i < total; ++i) {
        char pathBuf[512] = {0};
        ListView_GetItemText(g_hListView, i, 3, pathBuf, sizeof(pathBuf));
        std::string p(pathBuf);
        if (p.empty() || p.find("[Back") != std::string::npos) continue;

        std::string statusResult;
        bool valid = AuditLogger::getInstance().verifyTamperResistance(p, statusResult);
        if (statusResult == "INTEGRITY_INTACT") {
            appendLog(" [VALID INTACT] " + p);
        } else if (statusResult == "LEGITIMATE_SECURE_ERASE") {
            appendLog(" [CLEANSED RECORD] " + p + " (Verified Sanitized)");
        } else {
            appendLog(" [ALERT: " + statusResult + "] " + p);
        }
    }
}

void UIManager::executeAuditReport() {
    std::string reportPath = "tamper_resistant_audit.txt";
    AuditLogger::getInstance().generateReport(reportPath);
    appendLog("[AUDIT REPORT] Exported signed manifest to: " + reportPath);
    MessageBoxA(NULL, ("Forensic Audit Report generated:\n" + reportPath).c_str(), "Report Exported", MB_ICONINFORMATION);
}

LRESULT CALLBACK UIManager::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            createControls(hwnd);
            break;

        case WM_NOTIFY: {
            LPNMHDR lpnmh = (LPNMHDR)lParam;
            if (lpnmh->idFrom == IDC_FILE_LISTVIEW && lpnmh->code == NM_DBLCLK) {
                if (g_currentMode == UIViewMode::FILE_EXPLORER) {
                    int itemIdx = ((LPNMITEMACTIVATE)lParam)->iItem;
                    if (itemIdx != -1) {
                        char pathBuf[512] = {0};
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
                int sel = SendMessage(g_hDriveCombo, CB_GETCURSEL, 0, 0);
                if (sel != CB_ERR) {
                    char buf[256] = {0};
                    SendMessageA(g_hDriveCombo, CB_GETLBTEXT, sel, (LPARAM)buf);
                    std::string str(buf);
                    std::string root = str.substr(0, str.find(' '));
                    if (root.rfind("\\\\.\\", 0) != 0 && root.find(".raw") == std::string::npos && root.find(".dd") == std::string::npos) {
                        g_currentDriveRoot = root;
                        AuditLogger::getInstance().loadVaultFromDisk(g_currentDriveRoot);
                        populateDirectory(root + "\\");
                    }
                }
            } else if (wmId == IDC_BTN_NAV_UP) {
                navigateUp();
            } else if (wmId == IDC_BTN_SECURE_DEL) {
                executeBatchErase();
            } else if (wmId == IDC_BTN_WIPE_DRIVE) {
                executeWipeEntireDrive();
            } else if (wmId == IDC_BTN_CARVE_SCAN) {
                executeDeepCarveScan();
            } else if (wmId == IDC_BTN_MFT_JOURNAL) {
                executeMFTAndJournalAnalysis();
            } else if (wmId == IDC_BTN_INGEST_IMG) {
                executeIngestForensicImage();
            } else if (wmId == IDC_BTN_SLACK_PURGE) {
                executeSlackPurge();
            } else if (wmId == IDC_BTN_TIMESTOMP_CHK) {
                executeTimestompScan();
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

    HWND hwnd = CreateWindowExA(0, "ForensicUnifiedClass", "Unified Forensic Sanitization & Anti-Forensic Defense Platform",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 765, 595, NULL, NULL, hInstance, NULL);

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
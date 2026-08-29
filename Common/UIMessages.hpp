#pragma once

#ifndef WM_APP
#define WM_APP 0x8000
#endif

#define WM_APP_APPEND_LOG       (WM_APP + 101)
#define WM_APP_PROGRESS_SET     (WM_APP + 102)
#define WM_APP_CARVE_COMPLETE   (WM_APP + 103)
#define WM_APP_ERASE_COMPLETE   (WM_APP + 104)
#define WM_APP_PARITY_COMPLETE  (WM_APP + 105)
#define WM_APP_RECOVERY_DONE    (WM_APP + 106)
#define WM_APP_VAULT_ALERT      (WM_APP + 107)
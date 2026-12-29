// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Native Windows desktop integration (pure Win32 C23, zero <shlobj.h> / inline asm):
// - External URL opening via ShellExecuteW
// - Explorer file reveal via explorer.exe /select,"path"
// - PNG clipboard write via RegisterClipboardFormatW(L"PNG")
// - Native open/save file dialogs via GetOpenFileNameW / GetSaveFileNameW
// - Native folder picker via IFileOpenDialog (FOS_PICKFOLDERS, <shobjidl_core.h>)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif

#include <windows.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl_core.h>

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static wchar_t *vt_utf8_to_wide(const uint8_t *s, size_t len) {
    if (!s || len == 0) {
        wchar_t *z = (wchar_t *)calloc(1, sizeof(wchar_t));
        return z;
    }
    int need = MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, NULL, 0);
    if (need <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc(((size_t)need + 1) * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, w, need);
    w[need] = L'\0';
    return w;
}

static void vt_normalize_slashes(wchar_t *w) {
    if (!w) return;
    for (wchar_t *p = w; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }
}

static bool vt_wide_to_utf8_out(const wchar_t *w, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!w || !w[0]) return true;
    size_t wlen = wcslen(w);
    if (wlen > (size_t)INT_MAX) return false;
    int need = WideCharToMultiByte(CP_UTF8, 0, w, (int)wlen, NULL, 0, NULL, NULL);
    if (need <= 0) return false;
    size_t bytes = (size_t)need;
    if (!out || bytes > cap) return false;
    int wrote = WideCharToMultiByte(CP_UTF8, 0, w, (int)wlen, (char *)out, need, NULL, NULL);
    if (wrote != need) return false;
    if (out_len) *out_len = (size_t)wrote;
    return true;
}

int32_t vamptap_desktop_open_url(const uint8_t *url, size_t url_len) {
    if (!url || url_len == 0) return -2;
    wchar_t *wurl = vt_utf8_to_wide(url, url_len);
    if (!wurl) return -3;
    HINSTANCE h = ShellExecuteW(NULL, L"open", wurl, NULL, NULL, SW_SHOWNORMAL);
    free(wurl);
    return ((uintptr_t)h > 32u) ? 0 : -3;
}

int32_t vamptap_desktop_reveal_file(const uint8_t *path, size_t path_len) {
    if (!path || path_len == 0) return -2;
    wchar_t *wpath = vt_utf8_to_wide(path, path_len);
    if (!wpath) return -3;
    vt_normalize_slashes(wpath);
    size_t plen = wcslen(wpath);
    wchar_t *arg = (wchar_t *)malloc((plen + 16) * sizeof(wchar_t));
    if (!arg) { free(wpath); return -3; }
    memcpy(arg, L"/select,\"", 9 * sizeof(wchar_t));
    memcpy(arg + 9, wpath, plen * sizeof(wchar_t));
    arg[9 + plen] = L'"';
    arg[10 + plen] = L'\0';
    HINSTANCE h = ShellExecuteW(NULL, L"open", L"explorer.exe", arg, NULL, SW_SHOWNORMAL);
    free(arg);
    free(wpath);
    return ((uintptr_t)h > 32u) ? 0 : -3;
}

int32_t vamptap_desktop_clipboard_write_png(const uint8_t *bytes, size_t len) {
    if (!bytes || len == 0) return -2;
    UINT fmt = RegisterClipboardFormatW(L"PNG");
    if (fmt == 0) return -3;
    if (!OpenClipboard(NULL)) return -3;
    EmptyClipboard();
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!mem) {
        CloseClipboard();
        return -3;
    }
    void *dst = GlobalLock(mem);
    if (!dst) {
        GlobalFree(mem);
        CloseClipboard();
        return -3;
    }
    memcpy(dst, bytes, len);
    GlobalUnlock(mem);
    if (!SetClipboardData(fmt, mem)) {
        GlobalFree(mem);
        CloseClipboard();
        return -3;
    }
    CloseClipboard();
    return 0;
}

static int32_t vt_pick_folder(const wchar_t *wdir, uint8_t *out, size_t cap, size_t *out_len) {
    HRESULT hr_init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    bool uninit = SUCCEEDED(hr_init);
    IFileOpenDialog *dlg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    if (FAILED(hr) || !dlg) {
        if (uninit) CoUninitialize();
        return -1;
    }
    DWORD opts = 0;
    if (SUCCEEDED(IFileOpenDialog_GetOptions(dlg, &opts))) {
        IFileOpenDialog_SetOptions(dlg, opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    }
    (void)wdir;
    hr = IFileOpenDialog_Show(dlg, NULL);
    int32_t rc = 1;
    if (SUCCEEDED(hr)) {
        IShellItem *item = NULL;
        if (SUCCEEDED(IFileOpenDialog_GetResult(dlg, &item)) && item) {
            PWSTR path = NULL;
            if (SUCCEEDED(IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &path)) && path) {
                rc = vt_wide_to_utf8_out(path, out, cap, out_len) ? 0 : -3;
                CoTaskMemFree(path);
            } else {
                rc = -3;
            }
            IShellItem_Release(item);
        }
    } else if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        rc = 1;
    } else {
        rc = -3;
    }
    IFileOpenDialog_Release(dlg);
    if (uninit) CoUninitialize();
    return rc;
}

int32_t vamptap_desktop_open_file(const uint8_t *dir, size_t dir_len, int32_t folder, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    wchar_t *wdir = (dir && dir_len > 0) ? vt_utf8_to_wide(dir, dir_len) : NULL;
    vt_normalize_slashes(wdir);
    if (folder) {
        int32_t rc = vt_pick_folder(wdir, out, cap, out_len);
        free(wdir);
        return rc;
    }
    wchar_t file_buf[4096];
    file_buf[0] = L'\0';
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrInitialDir = (wdir && wdir[0]) ? wdir : NULL;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    BOOL ok = GetOpenFileNameW(&ofn);
    DWORD err = ok ? 0 : CommDlgExtendedError();
    free(wdir);
    if (!ok) return (err == 0) ? 1 : -3;
    return vt_wide_to_utf8_out(file_buf, out, cap, out_len) ? 0 : -3;
}

int32_t vamptap_desktop_save_file(const uint8_t *dir, size_t dir_len, const uint8_t *def_name, size_t def_len, uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    wchar_t *wdir = (dir && dir_len > 0) ? vt_utf8_to_wide(dir, dir_len) : NULL;
    vt_normalize_slashes(wdir);
    wchar_t file_buf[4096];
    file_buf[0] = L'\0';
    if (def_name && def_len > 0) {
        wchar_t *wdef = vt_utf8_to_wide(def_name, def_len);
        if (wdef) {
            size_t n = wcslen(wdef);
            if (n >= 4095) n = 4095;
            memcpy(file_buf, wdef, n * sizeof(wchar_t));
            file_buf[n] = L'\0';
            free(wdef);
        }
    }
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = (DWORD)(sizeof(file_buf) / sizeof(file_buf[0]));
    ofn.lpstrInitialDir = (wdir && wdir[0]) ? wdir : NULL;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    BOOL ok = GetSaveFileNameW(&ofn);
    DWORD err = ok ? 0 : CommDlgExtendedError();
    free(wdir);
    if (!ok) return (err == 0) ? 1 : -3;
    return vt_wide_to_utf8_out(file_buf, out, cap, out_len) ? 0 : -3;
}

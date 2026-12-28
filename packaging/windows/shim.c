// Vampire Tap - Windows CLI & extcap trampoline shim
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Tiny (~15 KB) executable copied as `tshark.exe`, `editcap.exe`, `dumpcap.exe`,
// `extcap\*.exe`, etc. Dispatches to sibling `vamptap.exe <tool> ...` (or
// `vamptap-dumpcap.exe ...` for `dumpcap.exe`) without requiring Windows symlink
// privileges or duplicating the main binary.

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

#include <windows.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static BOOL WINAPI ignore_ctrl_c(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) return TRUE;
    return FALSE;
}

static bool file_exists(const wchar_t *path) {
    DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// Skips argv[0] in raw Windows command line and returns pointer to the remaining arguments.
static const wchar_t *skip_argv0(const wchar_t *cmd) {
    const wchar_t *p = cmd;
    while (*p == L' ' || *p == L'\t') ++p;
    bool in_quote = false;
    while (*p) {
        if (*p == L'"') {
            in_quote = !in_quote;
        } else if (!in_quote && (*p == L' ' || *p == L'\t')) {
            break;
        }
        ++p;
    }
    while (*p == L' ' || *p == L'\t') ++p;
    return p;
}

int wmain(void) {
    wchar_t self[MAX_PATH * 2];
    DWORD slen = GetModuleFileNameW(NULL, self, (DWORD)(sizeof(self) / sizeof(self[0])));
    if (slen == 0 || slen >= sizeof(self) / sizeof(self[0])) return 2;

    wchar_t *slash = wcsrchr(self, L'\\');
    if (!slash) slash = wcsrchr(self, L'/');
    wchar_t dir[MAX_PATH * 2];
    const wchar_t *base = self;
    if (slash) {
        size_t dlen = (size_t)(slash - self + 1);
        memcpy(dir, self, dlen * sizeof(wchar_t));
        dir[dlen] = L'\0';
        base = slash + 1;
    } else {
        dir[0] = L'\0';
    }

    // Extract tool stem without trailing ".exe".
    wchar_t tool[128];
    size_t blen = wcslen(base);
    if (blen > 127) blen = 127;
    memcpy(tool, base, blen * sizeof(wchar_t));
    tool[blen] = L'\0';
    size_t tlen = blen;
    if (tlen > 4 && _wcsicmp(tool + tlen - 4, L".exe") == 0) {
        tool[tlen - 4] = L'\0';
    }

    wchar_t target[MAX_PATH * 2];
    bool prepend_tool = true;

    if (_wcsicmp(tool, L"dumpcap") == 0) {
        swprintf(target, sizeof(target) / sizeof(target[0]), L"%lsvamptap-dumpcap.exe", dir);
        if (file_exists(target)) {
            prepend_tool = false;
        } else {
            swprintf(target, sizeof(target) / sizeof(target[0]), L"%lsvamptap.exe", dir);
        }
    } else {
        swprintf(target, sizeof(target) / sizeof(target[0]), L"%lsvamptap.exe", dir);
        if (!file_exists(target)) {
            // extcap layout: libexec\extcap\<tool>.exe -> ..\..\bin\vamptap.exe or ..\vamptap.exe
            wchar_t alt[MAX_PATH * 2];
            swprintf(alt, sizeof(alt) / sizeof(alt[0]), L"%ls..\\..\\bin\\vamptap.exe", dir);
            if (file_exists(alt)) {
                size_t alen = wcslen(alt);
                memcpy(target, alt, (alen + 1) * sizeof(wchar_t));
            } else {
                swprintf(alt, sizeof(alt) / sizeof(alt[0]), L"%ls..\\vamptap.exe", dir);
                if (file_exists(alt)) {
                    size_t alen = wcslen(alt);
                    memcpy(target, alt, (alen + 1) * sizeof(wchar_t));
                }
            }
        }
    }

    const wchar_t *rest = skip_argv0(GetCommandLineW());
    size_t need = wcslen(target) + wcslen(tool) + wcslen(rest) + 16;
    wchar_t *cmdline = (wchar_t *)malloc(need * sizeof(wchar_t));
    if (!cmdline) return 2;

    if (prepend_tool) {
        if (*rest) swprintf(cmdline, need, L"\"%ls\" %ls %ls", target, tool, rest);
        else swprintf(cmdline, need, L"\"%ls\" %ls", target, tool);
    } else {
        if (*rest) swprintf(cmdline, need, L"\"%ls\" %ls", target, rest);
        else swprintf(cmdline, need, L"\"%ls\"", target);
    }

    SetConsoleCtrlHandler(ignore_ctrl_c, TRUE);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    BOOL ok = CreateProcessW(target, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(cmdline);
    if (!ok) {
        fwprintf(stderr, L"%ls: failed to launch %ls (error %lu)\n", tool, target, (unsigned long)GetLastError());
        return 127;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}

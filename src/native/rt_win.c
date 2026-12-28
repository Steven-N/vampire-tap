// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Win32 Platform Abstraction Layer (PAL) for `rt.Os` on Windows x64.
// Pure C23 Win32: thread-safe virtual POSIX fd table (0..4095), raw binary I/O
// (zero CRLF translation), explicit handle inheritance via VAMPTAP_INHERIT_FDS,
// Winsock2 sockets/DNS/interfaces in macOS sockaddr layout, unified poll(),
// BCrypt RNG, and Windows->POSIX timezone rule conversion.

#if defined(_WIN32)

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

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <bcrypt.h>

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Portable macOS errno space expected by `rt` (`src/rt/errno.blood`).
enum {
    VT_EPERM        = 1,
    VT_ENOENT       = 2,
    VT_ESRCH        = 3,
    VT_EINTR        = 4,
    VT_EIO          = 5,
    VT_ENXIO        = 6,
    VT_E2BIG        = 7,
    VT_ENOEXEC      = 8,
    VT_EBADF        = 9,
    VT_ECHILD       = 10,
    VT_ENOMEM       = 12,
    VT_EACCES       = 13,
    VT_EFAULT       = 14,
    VT_EBUSY        = 16,
    VT_EEXIST       = 17,
    VT_EXDEV        = 18,
    VT_ENODEV       = 19,
    VT_ENOTDIR      = 20,
    VT_EISDIR       = 21,
    VT_EINVAL       = 22,
    VT_EMFILE       = 24,
    VT_ENOTTY       = 25,
    VT_ENOSPC       = 28,
    VT_ESPIPE       = 29,
    VT_EPIPE        = 32,
    VT_ERANGE       = 34,
    VT_EAGAIN       = 35,
    VT_EINPROGRESS  = 36,
    VT_EALREADY     = 37,
    VT_ENOTSOCK     = 38,
    VT_EMSGSIZE     = 40,
    VT_EPROTOTYPE   = 41,
    VT_ENOPROTOOPT  = 42,
    VT_EPROTONOSUP  = 43,
    VT_ENOTSUP      = 45,
    VT_EAFNOSUPPORT = 47,
    VT_EADDRINUSE   = 48,
    VT_EADDRNOTAVAIL = 49,
    VT_ENETDOWN     = 50,
    VT_ENETUNREACH  = 51,
    VT_ECONNABORTED = 53,
    VT_ECONNRESET   = 54,
    VT_ENOBUFS      = 55,
    VT_EISCONN      = 56,
    VT_ENOTCONN     = 57,
    VT_ETIMEDOUT    = 60,
    VT_ECONNREFUSED = 61,
    VT_ELOOP        = 62,
    VT_ENAMETOOLONG = 63,
    VT_EHOSTUNREACH = 65,
    VT_ENOTEMPTY    = 66,
    VT_ENOSYS       = 78,
    VT_EOVERFLOW    = 84,
};

// macOS open flags
enum {
    VT_O_RDONLY   = 0x0,
    VT_O_WRONLY   = 0x1,
    VT_O_RDWR     = 0x2,
    VT_O_ACCMODE  = 0x3,
    VT_O_NONBLOCK = 0x4,
    VT_O_APPEND   = 0x8,
    VT_O_CREAT    = 0x200,
    VT_O_TRUNC    = 0x400,
    VT_O_EXCL     = 0x800,
    VT_O_CLOEXEC  = 0x1000000,
};

// macOS S_IF* file modes
enum {
    VT_S_IFDIR = 0040000,
    VT_S_IFCHR = 0020000,
    VT_S_IFIFO = 0010000,
    VT_S_IFREG = 0100000,
    VT_S_IFLNK = 0120000,
    VT_S_IFSOCK = 0140000,
};

#define VT_MAX_FDS 4096
#define VT_MAX_CHILDREN 256
#define VT_EPOCH_DIFF_100NS 116444736000000000ULL

typedef struct vt_win_stat {
    uint32_t dev;
    uint16_t mode;
    uint16_t nlink;
    uint64_t ino;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t pad0;
    int64_t  atime_sec;
    int64_t  atime_nsec;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
    int64_t  ctime_sec;
    int64_t  ctime_nsec;
    int64_t  birth_sec;
    int64_t  birth_nsec;
    int64_t  size;
    int64_t  blocks;
    uint32_t blksize;
    uint32_t pad1;
} vt_win_stat_t;

enum vt_fd_kind {
    VT_FD_NONE = 0,
    VT_FD_FILE,
    VT_FD_PIPE,
    VT_FD_SOCKET,
    VT_FD_SIGNAL,
    VT_FD_NPCAP,
};

typedef struct vt_fd_entry {
    enum vt_fd_kind kind;
    HANDLE   h;
    SOCKET   s;
    int32_t  flags;
    int32_t  cloexec;
    int32_t  pipe_write; /* 1 for write end of pipe, 0 for read end */
    int32_t  owned;      /* 0 for raw inherited stdio handles we shouldn't double-close */
    SRWLOCK  io_lock;    /* serializes pread/pwrite/truncate pointer save-restore */
} vt_fd_entry_t;

typedef struct vt_child_entry {
    int32_t pid;
    HANDLE  hproc;
    int     used;
} vt_child_entry_t;

static INIT_ONCE       g_init_once = INIT_ONCE_STATIC_INIT;
static SRWLOCK         g_fd_lock   = SRWLOCK_INIT;
static vt_fd_entry_t   g_fds[VT_MAX_FDS];

static SRWLOCK         g_child_lock = SRWLOCK_INIT;
static vt_child_entry_t g_children[VT_MAX_CHILDREN];

static SRWLOCK         g_sig_lock    = SRWLOCK_INIT;
static volatile LONG   g_sig_pending = 0;
static uint32_t        g_sig_watched = 0;
static uint32_t        g_sig_ignored = 0;
static HANDLE          g_sig_event   = NULL;

// ---------------------------------------------------------------------------
// Error code mapping
// ---------------------------------------------------------------------------

static int32_t win32_err_to_mac(DWORD err) {
    switch (err) {
    case ERROR_SUCCESS:             return 0;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:        return VT_ENOENT;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_PRIVILEGE_NOT_HELD:  return VT_EACCES;
    case ERROR_INVALID_HANDLE:      return VT_EBADF;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:         return VT_ENOMEM;
    case ERROR_TOO_MANY_OPEN_FILES: return VT_EMFILE;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:      return VT_EEXIST;
    case ERROR_DIR_NOT_EMPTY:       return VT_ENOTEMPTY;
    case ERROR_DIRECTORY:           return VT_ENOTDIR;
    case ERROR_NOT_SAME_DEVICE:     return VT_EXDEV;
    case ERROR_BROKEN_PIPE:
    case ERROR_NO_DATA:
    case ERROR_PIPE_NOT_CONNECTED:  return VT_EPIPE;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:    return VT_ENOSPC;
    case ERROR_FILENAME_EXCED_RANGE:return VT_ENAMETOOLONG;
    case ERROR_BUSY:                return VT_EBUSY;
    case ERROR_BAD_EXE_FORMAT:      return VT_ENOEXEC;
    case ERROR_CALL_NOT_IMPLEMENTED:return VT_ENOSYS;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:        return VT_EINVAL;
    case ERROR_IO_PENDING:          return VT_EAGAIN;
    default:                        return VT_EIO;
    }
}

static int32_t wsa_err_to_mac(int err) {
    switch (err) {
    case 0:                  return 0;
    case WSAEINTR:           return VT_EINTR;
    case WSAEBADF:           return VT_EBADF;
    case WSAEACCES:          return VT_EACCES;
    case WSAEFAULT:          return VT_EFAULT;
    case WSAEINVAL:          return VT_EINVAL;
    case WSAEMFILE:          return VT_EMFILE;
    case WSAEWOULDBLOCK:     return VT_EAGAIN;
    case WSAEINPROGRESS:     return VT_EINPROGRESS;
    case WSAEALREADY:        return VT_EALREADY;
    case WSAENOTSOCK:        return VT_ENOTSOCK;
    case WSAEMSGSIZE:        return VT_EMSGSIZE;
    case WSAEPROTOTYPE:      return VT_EPROTOTYPE;
    case WSAENOPROTOOPT:     return VT_ENOPROTOOPT;
    case WSAEPROTONOSUPPORT: return VT_EPROTONOSUP;
    case WSAEOPNOTSUPP:      return VT_ENOTSUP;
    case WSAEAFNOSUPPORT:    return VT_EAFNOSUPPORT;
    case WSAEADDRINUSE:      return VT_EADDRINUSE;
    case WSAEADDRNOTAVAIL:   return VT_EADDRNOTAVAIL;
    case WSAENETDOWN:        return VT_ENETDOWN;
    case WSAENETUNREACH:     return VT_ENETUNREACH;
    case WSAECONNABORTED:    return VT_ECONNABORTED;
    case WSAECONNRESET:      return VT_ECONNRESET;
    case WSAENOBUFS:         return VT_ENOBUFS;
    case WSAEISCONN:         return VT_EISCONN;
    case WSAENOTCONN:        return VT_ENOTCONN;
    case WSAETIMEDOUT:       return VT_ETIMEDOUT;
    case WSAECONNREFUSED:    return VT_ECONNREFUSED;
    case WSAEHOSTUNREACH:    return VT_EHOSTUNREACH;
    default:                 return VT_EIO;
    }
}

// ---------------------------------------------------------------------------
// UTF-8 <-> UTF-16 helpers
// ---------------------------------------------------------------------------

static wchar_t *utf8_to_wide(const uint8_t *s, size_t len) {
    if (!s || len == 0) {
        wchar_t *w = (wchar_t *)calloc(1, sizeof(wchar_t));
        return w;
    }
    int need = MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, NULL, 0);
    if (need <= 0) return NULL;
    wchar_t *w = (wchar_t *)malloc(((size_t)need + 1) * sizeof(wchar_t));
    if (!w) return NULL;
    int got = MultiByteToWideChar(CP_UTF8, 0, (const char *)s, (int)len, w, need);
    if (got <= 0) { free(w); return NULL; }
    w[got] = L'\0';
    return w;
}

static wchar_t *utf8_path_to_wide(const uint8_t *s, size_t len) {
    if (len == 9 && memcmp(s, "/dev/null", 9) == 0) {
        wchar_t *w = (wchar_t *)malloc(4 * sizeof(wchar_t));
        if (w) { w[0] = L'N'; w[1] = L'U'; w[2] = L'L'; w[3] = L'\0'; }
        return w;
    }
    // Strip leading '/' before a Windows drive letter ("/C:/..." -> "C:\\...")
    // so POSIX-oriented callers (e.g. wsutil_filesystem) work transparently.
    if (s && len >= 3 && s[0] == '/' &&
        ((s[1] >= 'A' && s[1] <= 'Z') || (s[1] >= 'a' && s[1] <= 'z')) && s[2] == ':') {
        s++;
        len--;
    }
    wchar_t *w = utf8_to_wide(s, len);
    if (!w) return NULL;
    for (wchar_t *p = w; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }
    return w;
}

static int wide_to_utf8_buf(const wchar_t *w, int wlen, uint8_t *out, size_t cap) {
    if (!w || wlen == 0) return 0;
    int need = WideCharToMultiByte(CP_UTF8, 0, w, wlen, NULL, 0, NULL, NULL);
    if (need <= 0) return 0;
    if (!out || (size_t)need > cap) return -need;
    int got = WideCharToMultiByte(CP_UTF8, 0, w, wlen, (char *)out, (int)cap, NULL, NULL);
    return got > 0 ? got : 0;
}

// ---------------------------------------------------------------------------
// Console signal handler & one-time initialization
// ---------------------------------------------------------------------------

static BOOL WINAPI vt_ctrl_handler(DWORD ctrl_type) {
    int sig = 0;
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) sig = 2; /* SIGINT */
    else if (ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) sig = 15; /* SIGTERM */
    if (sig == 0) return FALSE;
    AcquireSRWLockShared(&g_sig_lock);
    bool watched = (g_sig_watched & (1u << sig)) != 0;
    HANDLE ev = g_sig_event;
    ReleaseSRWLockShared(&g_sig_lock);
    if (!watched) return FALSE;
    InterlockedOr(&g_sig_pending, (LONG)(1u << sig));
    if (ev) SetEvent(ev);
    return TRUE;
}

static void init_std_fd(int fd, DWORD std_id, int32_t mode_flag) {
    HANDLE h = GetStdHandle(std_id);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    DWORD ft = GetFileType(h);
    enum vt_fd_kind kind = (ft == FILE_TYPE_PIPE) ? VT_FD_PIPE : VT_FD_FILE;
    g_fds[fd].kind = kind;
    g_fds[fd].h = h;
    g_fds[fd].s = INVALID_SOCKET;
    g_fds[fd].flags = mode_flag;
    g_fds[fd].cloexec = 0;
    g_fds[fd].pipe_write = (fd != 0) ? 1 : 0;
    g_fds[fd].owned = 0;
    InitializeSRWLock(&g_fds[fd].io_lock);
}

static void adopt_inherited_fds(void) {
    wchar_t buf[4096];
    DWORD n = GetEnvironmentVariableW(L"VAMPTAP_INHERIT_FDS", buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return;
    // Clear so grandchildren do not mis-adopt our handles unless explicitly passed.
    SetEnvironmentVariableW(L"VAMPTAP_INHERIT_FDS", NULL);

    wchar_t *p = buf;
    while (*p) {
        while (*p == L',' || *p == L' ') ++p;
        if (!*p) break;
        wchar_t *eq = wcschr(p, L'=');
        if (!eq) break;
        *eq = L'\0';
        int fd = (int)wcstol(p, NULL, 10);
        p = eq + 1;
        wchar_t *comma = wcschr(p, L',');
        if (comma) *comma = L'\0';

        wchar_t tag = L'A';
        if (p[0] && p[1] == L':') {
            tag = p[0];
            p += 2;
        }
        uint64_t raw = wcstoull(p, NULL, 16);
        if (fd >= 0 && fd < VT_MAX_FDS && raw != 0) {
            HANDLE h = (HANDLE)(uintptr_t)raw;
            enum vt_fd_kind kind = VT_FD_FILE;
            int32_t pwrite = 0;
            if (tag == L'S') {
                kind = VT_FD_SOCKET;
            } else if (tag == L'P') {
                kind = VT_FD_PIPE; pwrite = 0;
            } else if (tag == L'W') {
                kind = VT_FD_PIPE; pwrite = 1;
            } else if (tag == L'F') {
                kind = VT_FD_FILE;
            } else {
                DWORD ft = GetFileType(h);
                kind = (ft == FILE_TYPE_PIPE) ? VT_FD_PIPE : VT_FD_FILE;
            }
            g_fds[fd].kind = kind;
            g_fds[fd].h = (kind == VT_FD_SOCKET) ? INVALID_HANDLE_VALUE : h;
            g_fds[fd].s = (kind == VT_FD_SOCKET) ? (SOCKET)(uintptr_t)raw : INVALID_SOCKET;
            g_fds[fd].flags = VT_O_RDWR;
            g_fds[fd].cloexec = 0;
            g_fds[fd].pipe_write = pwrite;
            g_fds[fd].owned = 1;
            InitializeSRWLock(&g_fds[fd].io_lock);
        }
        if (!comma) break;
        p = comma + 1;
    }
}

static BOOL CALLBACK vt_init_callback(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    memset(g_fds, 0, sizeof(g_fds));
    for (int i = 0; i < VT_MAX_FDS; ++i) {
        g_fds[i].h = INVALID_HANDLE_VALUE;
        g_fds[i].s = INVALID_SOCKET;
    }
    init_std_fd(0, STD_INPUT_HANDLE, VT_O_RDONLY);
    init_std_fd(1, STD_OUTPUT_HANDLE, VT_O_WRONLY);
    init_std_fd(2, STD_ERROR_HANDLE, VT_O_WRONLY);
    adopt_inherited_fds();
    SetConsoleCtrlHandler(vt_ctrl_handler, TRUE);
    return TRUE;
}

static void vt_ensure_init(void) {
    InitOnceExecuteOnce(&g_init_once, vt_init_callback, NULL, NULL);
}

static int32_t alloc_fd_locked(int32_t min_fd, enum vt_fd_kind kind, HANDLE h, SOCKET s, int32_t flags, int32_t cloexec, int32_t pipe_write) {
    int32_t start = min_fd < 0 ? 0 : min_fd;
    if (start >= VT_MAX_FDS) return -VT_EMFILE;
    for (int32_t i = start; i < VT_MAX_FDS; ++i) {
        if (g_fds[i].kind == VT_FD_NONE) {
            g_fds[i].kind = kind;
            g_fds[i].h = h;
            g_fds[i].s = s;
            g_fds[i].flags = flags;
            g_fds[i].cloexec = cloexec ? 1 : 0;
            g_fds[i].pipe_write = pipe_write;
            g_fds[i].owned = 1;
            InitializeSRWLock(&g_fds[i].io_lock);
            return i;
        }
    }
    return -VT_EMFILE;
}

static bool get_fd_copy(int32_t fd, vt_fd_entry_t *out) {
    if (fd < 0 || fd >= VT_MAX_FDS) return false;
    AcquireSRWLockShared(&g_fd_lock);
    bool ok = g_fds[fd].kind != VT_FD_NONE;
    if (ok) *out = g_fds[fd];
    ReleaseSRWLockShared(&g_fd_lock);
    return ok;
}

// ---------------------------------------------------------------------------
// Wire & Npcap adoption helpers
// ---------------------------------------------------------------------------

int32_t vt_win_adopt_wire_handle(uint64_t handle_val, int32_t is_socket) {
    vt_ensure_init();
    if (handle_val == 0) return -VT_EBADF;
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t fd;
    if (is_socket) {
        fd = alloc_fd_locked(3, VT_FD_SOCKET, INVALID_HANDLE_VALUE, (SOCKET)(uintptr_t)handle_val, VT_O_RDWR, 1, 0);
    } else {
        fd = alloc_fd_locked(3, VT_FD_PIPE, (HANDLE)(uintptr_t)handle_val, INVALID_SOCKET, VT_O_RDWR, 1, 0);
    }
    ReleaseSRWLockExclusive(&g_fd_lock);
    return fd;
}

int32_t vt_win_register_npcap_event(uint64_t event_handle) {
    vt_ensure_init();
    if (event_handle == 0) return -VT_EINVAL;
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t fd = alloc_fd_locked(3, VT_FD_NPCAP, (HANDLE)(uintptr_t)event_handle, INVALID_SOCKET, VT_O_RDONLY, 1, 0);
    if (fd >= 0) g_fds[fd].owned = 0; /* owned by Npcap pcap_t */
    ReleaseSRWLockExclusive(&g_fd_lock);
    return fd;
}

void vt_win_unregister_npcap_fd(int32_t fd) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return;
    AcquireSRWLockExclusive(&g_fd_lock);
    if (g_fds[fd].kind == VT_FD_NPCAP) {
        g_fds[fd].kind = VT_FD_NONE;
        g_fds[fd].h = INVALID_HANDLE_VALUE;
    }
    ReleaseSRWLockExclusive(&g_fd_lock);
}

// ---------------------------------------------------------------------------
// Random
// ---------------------------------------------------------------------------

void vt_win_random(uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
    NTSTATUS st = BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) {
        // Fallback so random() never leaves zeroed output if BCrypt fails unexpectedly.
        uint64_t x = GetTickCount64() ^ ((uint64_t)GetCurrentProcessId() << 32) ^ (uintptr_t)buf;
        for (size_t i = 0; i < len; ++i) {
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            buf[i] = (uint8_t)((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
    }
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

int32_t vt_win_open(const uint8_t *path, size_t path_len, int32_t flags, uint32_t mode) {
    vt_ensure_init();
    (void)mode;
    if (!path || path_len == 0) return -VT_ENOENT;
    for (size_t i = 0; i < path_len; ++i) {
        if (path[i] == 0) return -VT_ENOENT;
    }
    wchar_t *wpath = utf8_path_to_wide(path, path_len);
    if (!wpath) return -VT_ENOMEM;

    DWORD access = 0;
    int32_t acc = flags & VT_O_ACCMODE;
    if (acc == VT_O_RDONLY) access = GENERIC_READ;
    else if (acc == VT_O_WRONLY) access = GENERIC_WRITE;
    else access = GENERIC_READ | GENERIC_WRITE;

    DWORD disp = OPEN_EXISTING;
    bool creat = (flags & VT_O_CREAT) != 0;
    bool excl  = (flags & VT_O_EXCL) != 0;
    bool trunc = (flags & VT_O_TRUNC) != 0;
    if (creat && excl) disp = CREATE_NEW;
    else if (creat && trunc) disp = CREATE_ALWAYS;
    else if (creat) disp = OPEN_ALWAYS;
    else if (trunc) disp = TRUNCATE_EXISTING;

    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    DWORD attr = FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(wpath, access, share, NULL, disp, attr, NULL);
    DWORD err = GetLastError();
    if (h == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED && acc == VT_O_RDONLY) {
        // Opening a directory read-only requires FILE_FLAG_BACKUP_SEMANTICS on Win32.
        DWORD fa = GetFileAttributesW(wpath);
        if (fa != INVALID_FILE_ATTRIBUTES && (fa & FILE_ATTRIBUTE_DIRECTORY)) {
            h = CreateFileW(wpath, access, share, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            err = GetLastError();
        }
    }
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) return -win32_err_to_mac(err);

    DWORD ft = GetFileType(h);
    enum vt_fd_kind kind = (ft == FILE_TYPE_PIPE) ? VT_FD_PIPE : VT_FD_FILE;
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t fd = alloc_fd_locked(3, kind, h, INVALID_SOCKET,
        flags & (VT_O_ACCMODE | VT_O_NONBLOCK | VT_O_APPEND),
        (flags & VT_O_CLOEXEC) != 0,
        acc != VT_O_RDONLY);
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (fd < 0) {
        CloseHandle(h);
        return fd;
    }
    return fd;
}

int32_t vt_win_open_temp_unlinked(const uint8_t *dir, size_t dir_len) {
    vt_ensure_init();
    wchar_t wdir[MAX_PATH];
    if (dir && dir_len > 0) {
        wchar_t *tmp = utf8_path_to_wide(dir, dir_len);
        if (!tmp) return -VT_ENOMEM;
        size_t n = wcslen(tmp);
        if (n >= MAX_PATH) n = MAX_PATH - 1;
        memcpy(wdir, tmp, n * sizeof(wchar_t));
        wdir[n] = L'\0';
        free(tmp);
    } else {
        DWORD n = GetTempPathW(MAX_PATH, wdir);
        if (n == 0 || n >= MAX_PATH) return -VT_ENOENT;
    }
    size_t dlen = wcslen(wdir);
    if (dlen > 0 && wdir[dlen - 1] != L'\\' && dlen + 1 < MAX_PATH) {
        wdir[dlen++] = L'\\';
        wdir[dlen] = L'\0';
    }
    uint8_t rnd[12];
    DWORD pid = GetCurrentProcessId();
    for (int attempt = 0; attempt < 64; ++attempt) {
        vt_win_random(rnd, sizeof(rnd));
        wchar_t wpath[MAX_PATH + 64];
        swprintf(wpath, sizeof(wpath) / sizeof(wpath[0]),
            L"%lsvt-cow-%lu-%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x.tmp",
            wdir, (unsigned long)pid,
            rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5],
            rnd[6], rnd[7], rnd[8], rnd[9], rnd[10], rnd[11]);
        HANDLE h = CreateFileW(
            wpath,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
            NULL);
        if (h != INVALID_HANDLE_VALUE) {
            AcquireSRWLockExclusive(&g_fd_lock);
            int32_t fd = alloc_fd_locked(3, VT_FD_FILE, h, INVALID_SOCKET, VT_O_RDWR, 1, 0);
            ReleaseSRWLockExclusive(&g_fd_lock);
            if (fd < 0) { CloseHandle(h); return fd; }
            return fd;
        }
        DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
            return -win32_err_to_mac(err);
        }
    }
    return -VT_EEXIST;
}

int32_t vt_win_close(int32_t fd) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    AcquireSRWLockExclusive(&g_fd_lock);
    vt_fd_entry_t e = g_fds[fd];
    if (e.kind == VT_FD_NONE) {
        ReleaseSRWLockExclusive(&g_fd_lock);
        return -VT_EBADF;
    }
    g_fds[fd].kind = VT_FD_NONE;
    g_fds[fd].h = INVALID_HANDLE_VALUE;
    g_fds[fd].s = INVALID_SOCKET;
    ReleaseSRWLockExclusive(&g_fd_lock);

    if (e.kind == VT_FD_SOCKET) {
        if (e.s != INVALID_SOCKET) closesocket(e.s);
    } else if (e.kind == VT_FD_SIGNAL) {
        AcquireSRWLockExclusive(&g_sig_lock);
        if (g_sig_event == e.h) g_sig_event = NULL;
        g_sig_watched = 0;
        ReleaseSRWLockExclusive(&g_sig_lock);
        if (e.h && e.h != INVALID_HANDLE_VALUE) CloseHandle(e.h);
    } else if (e.kind == VT_FD_NPCAP) {
        // Event handle is owned by Npcap pcap_t; do not close here.
    } else if (e.owned && e.h && e.h != INVALID_HANDLE_VALUE) {
        CloseHandle(e.h);
    }
    return 0;
}

int64_t vt_win_read(int32_t fd, uint8_t *buf, size_t len) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (len == 0) return 0;
    if (!buf) return -VT_EFAULT;
    DWORD want = len > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)len;

    if (e.kind == VT_FD_SOCKET) {
        int r = recv(e.s, (char *)buf, (int)want, 0);
        if (r == SOCKET_ERROR) return -wsa_err_to_mac(WSAGetLastError());
        return (int64_t)r;
    }
    if (e.kind == VT_FD_PIPE) {
        if (e.flags & VT_O_NONBLOCK) {
            DWORD avail = 0;
            if (!PeekNamedPipe(e.h, NULL, 0, NULL, &avail, NULL)) {
                DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) return 0;
                return -win32_err_to_mac(err);
            }
            if (avail == 0) return -VT_EAGAIN;
            if (avail < want) want = avail;
        }
        DWORD got = 0;
        if (!ReadFile(e.h, buf, want, &got, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
            return -win32_err_to_mac(err);
        }
        return (int64_t)got;
    }
    if (e.kind == VT_FD_FILE) {
        DWORD got = 0;
        if (!ReadFile(e.h, buf, want, &got, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
            return -win32_err_to_mac(err);
        }
        return (int64_t)got;
    }
    return -VT_EBADF;
}

int64_t vt_win_read_at(int32_t fd, uint8_t *buf, size_t len, int64_t offset) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    if (offset < 0) return -VT_EINVAL;
    if (len == 0) return 0;
    if (!buf) return -VT_EFAULT;

    AcquireSRWLockShared(&g_fd_lock);
    if (g_fds[fd].kind != VT_FD_FILE) {
        enum vt_fd_kind k = g_fds[fd].kind;
        ReleaseSRWLockShared(&g_fd_lock);
        return (k == VT_FD_NONE) ? -VT_EBADF : -VT_ESPIPE;
    }
    HANDLE h = g_fds[fd].h;
    AcquireSRWLockExclusive(&g_fds[fd].io_lock);
    LARGE_INTEGER zero = {0}, saved = {0};
    BOOL have_pos = SetFilePointerEx(h, zero, &saved, FILE_CURRENT);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)((uint64_t)offset & 0xffffffffULL);
    ov.OffsetHigh = (DWORD)((uint64_t)offset >> 32);
    DWORD want = len > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)len;
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, want, &got, &ov);
    DWORD err = ok ? 0 : GetLastError();
    if (have_pos) SetFilePointerEx(h, saved, NULL, FILE_BEGIN);
    ReleaseSRWLockExclusive(&g_fds[fd].io_lock);
    ReleaseSRWLockShared(&g_fd_lock);

    if (!ok) {
        if (err == ERROR_HANDLE_EOF) return 0;
        return -win32_err_to_mac(err);
    }
    return (int64_t)got;
}

int64_t vt_win_write(int32_t fd, const uint8_t *buf, size_t len) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (len == 0) return 0;
    if (!buf) return -VT_EFAULT;
    DWORD want = len > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)len;

    if (e.kind == VT_FD_SOCKET) {
        int r = send(e.s, (const char *)buf, (int)want, 0);
        if (r == SOCKET_ERROR) return -wsa_err_to_mac(WSAGetLastError());
        return (int64_t)r;
    }
    if (e.kind == VT_FD_PIPE || e.kind == VT_FD_FILE) {
        if (e.kind == VT_FD_FILE && (e.flags & VT_O_APPEND)) {
            AcquireSRWLockShared(&g_fd_lock);
            if (g_fds[fd].kind == VT_FD_FILE) {
                AcquireSRWLockExclusive(&g_fds[fd].io_lock);
                LARGE_INTEGER zero = {0};
                SetFilePointerEx(g_fds[fd].h, zero, NULL, FILE_END);
                DWORD wrote = 0;
                BOOL ok = WriteFile(g_fds[fd].h, buf, want, &wrote, NULL);
                DWORD err = ok ? 0 : GetLastError();
                ReleaseSRWLockExclusive(&g_fds[fd].io_lock);
                ReleaseSRWLockShared(&g_fd_lock);
                return ok ? (int64_t)wrote : -win32_err_to_mac(err);
            }
            ReleaseSRWLockShared(&g_fd_lock);
            return -VT_EBADF;
        }
        DWORD wrote = 0;
        if (!WriteFile(e.h, buf, want, &wrote, NULL)) {
            return -win32_err_to_mac(GetLastError());
        }
        return (int64_t)wrote;
    }
    return -VT_EBADF;
}

int64_t vt_win_write_at(int32_t fd, const uint8_t *buf, size_t len, int64_t offset) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    if (offset < 0) return -VT_EINVAL;
    if (len == 0) return 0;
    if (!buf) return -VT_EFAULT;

    AcquireSRWLockShared(&g_fd_lock);
    if (g_fds[fd].kind != VT_FD_FILE) {
        enum vt_fd_kind k = g_fds[fd].kind;
        ReleaseSRWLockShared(&g_fd_lock);
        return (k == VT_FD_NONE) ? -VT_EBADF : -VT_ESPIPE;
    }
    HANDLE h = g_fds[fd].h;
    AcquireSRWLockExclusive(&g_fds[fd].io_lock);
    LARGE_INTEGER zero = {0}, saved = {0};
    BOOL have_pos = SetFilePointerEx(h, zero, &saved, FILE_CURRENT);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)((uint64_t)offset & 0xffffffffULL);
    ov.OffsetHigh = (DWORD)((uint64_t)offset >> 32);
    DWORD want = len > 0x7fffffffULL ? 0x7fffffffUL : (DWORD)len;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, buf, want, &wrote, &ov);
    DWORD err = ok ? 0 : GetLastError();
    if (have_pos) SetFilePointerEx(h, saved, NULL, FILE_BEGIN);
    ReleaseSRWLockExclusive(&g_fds[fd].io_lock);
    ReleaseSRWLockShared(&g_fd_lock);

    return ok ? (int64_t)wrote : -win32_err_to_mac(err);
}

int64_t vt_win_seek(int32_t fd, int64_t offset, int32_t whence) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (e.kind != VT_FD_FILE) return -VT_ESPIPE;
    DWORD method;
    if (whence == 0) method = FILE_BEGIN;
    else if (whence == 1) method = FILE_CURRENT;
    else if (whence == 2) method = FILE_END;
    else return -VT_EINVAL;
    LARGE_INTEGER li, out;
    li.QuadPart = offset;
    if (!SetFilePointerEx(e.h, li, &out, method)) return -win32_err_to_mac(GetLastError());
    return out.QuadPart;
}

int32_t vt_win_truncate(int32_t fd, int64_t size) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    if (size < 0) return -VT_EINVAL;
    AcquireSRWLockShared(&g_fd_lock);
    if (g_fds[fd].kind != VT_FD_FILE) {
        ReleaseSRWLockShared(&g_fd_lock);
        return -VT_EBADF;
    }
    HANDLE h = g_fds[fd].h;
    AcquireSRWLockExclusive(&g_fds[fd].io_lock);
    LARGE_INTEGER zero = {0}, saved = {0}, target;
    target.QuadPart = size;
    BOOL have_pos = SetFilePointerEx(h, zero, &saved, FILE_CURRENT);
    BOOL ok = SetFilePointerEx(h, target, NULL, FILE_BEGIN) && SetEndOfFile(h);
    DWORD err = ok ? 0 : GetLastError();
    if (have_pos) SetFilePointerEx(h, saved, NULL, FILE_BEGIN);
    ReleaseSRWLockExclusive(&g_fds[fd].io_lock);
    ReleaseSRWLockShared(&g_fd_lock);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_sync(int32_t fd) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (e.kind != VT_FD_FILE) return 0;
    return FlushFileBuffers(e.h) ? 0 : -win32_err_to_mac(GetLastError());
}

int32_t vt_win_is_tty(int32_t fd) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return 0;
    if (e.kind != VT_FD_FILE) return 0;
    DWORD mode = 0;
    return GetConsoleMode(e.h, &mode) ? 1 : 0;
}

int32_t vt_win_flags(int32_t fd) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    return e.flags;
}

int32_t vt_win_set_flags(int32_t fd, int32_t flags) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    AcquireSRWLockExclusive(&g_fd_lock);
    if (g_fds[fd].kind == VT_FD_NONE) {
        ReleaseSRWLockExclusive(&g_fd_lock);
        return -VT_EBADF;
    }
    int32_t keep = g_fds[fd].flags & VT_O_ACCMODE;
    g_fds[fd].flags = keep | (flags & (VT_O_NONBLOCK | VT_O_APPEND));
    enum vt_fd_kind k = g_fds[fd].kind;
    SOCKET s = g_fds[fd].s;
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (k == VT_FD_SOCKET) {
        u_long nb = (flags & VT_O_NONBLOCK) ? 1UL : 0UL;
        if (ioctlsocket(s, FIONBIO, &nb) != 0) return -wsa_err_to_mac(WSAGetLastError());
    }
    return 0;
}

int32_t vt_win_close_on_exec(int32_t fd, int32_t set) {
    vt_ensure_init();
    if (fd < 0 || fd >= VT_MAX_FDS) return -VT_EBADF;
    AcquireSRWLockExclusive(&g_fd_lock);
    if (g_fds[fd].kind == VT_FD_NONE) {
        ReleaseSRWLockExclusive(&g_fd_lock);
        return -VT_EBADF;
    }
    int32_t cur = g_fds[fd].cloexec;
    if (set >= 0) g_fds[fd].cloexec = set & 1;
    ReleaseSRWLockExclusive(&g_fd_lock);
    return (set < 0) ? cur : 0;
}

int32_t vt_win_duplicate(int32_t fd, int32_t least) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (least < 0 || least >= VT_MAX_FDS) return -VT_EINVAL;

    HANDLE dup_h = INVALID_HANDLE_VALUE;
    SOCKET dup_s = INVALID_SOCKET;
    if (e.kind == VT_FD_SOCKET) {
        WSAPROTOCOL_INFOW pi;
        if (WSADuplicateSocketW(e.s, GetCurrentProcessId(), &pi) != 0) {
            return -wsa_err_to_mac(WSAGetLastError());
        }
        dup_s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
        if (dup_s == INVALID_SOCKET) return -wsa_err_to_mac(WSAGetLastError());
    } else if (e.h && e.h != INVALID_HANDLE_VALUE) {
        if (!DuplicateHandle(GetCurrentProcess(), e.h, GetCurrentProcess(), &dup_h, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            return -win32_err_to_mac(GetLastError());
        }
    } else {
        return -VT_EBADF;
    }

    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t nfd = alloc_fd_locked(least, e.kind, dup_h, dup_s, e.flags, 1, e.pipe_write);
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (nfd < 0) {
        if (dup_s != INVALID_SOCKET) closesocket(dup_s);
        if (dup_h != INVALID_HANDLE_VALUE) CloseHandle(dup_h);
        return nfd;
    }
    return nfd;
}

// ---------------------------------------------------------------------------
// Filesystem metadata & operations
// ---------------------------------------------------------------------------

static void filetime_to_unix(FILETIME ft, int64_t *sec, int64_t *nsec) {
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    if (t < VT_EPOCH_DIFF_100NS) {
        *sec = 0; *nsec = 0;
        return;
    }
    uint64_t u = t - VT_EPOCH_DIFF_100NS;
    *sec = (int64_t)(u / 10000000ULL);
    *nsec = (int64_t)((u % 10000000ULL) * 100ULL);
}

static FILETIME unix_ns_to_filetime(int64_t ns) {
    uint64_t ticks = VT_EPOCH_DIFF_100NS + (uint64_t)(ns > 0 ? ns / 100 : 0);
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(ticks & 0xffffffffULL);
    ft.dwHighDateTime = (DWORD)(ticks >> 32);
    return ft;
}

static bool has_exe_suffix(const wchar_t *w) {
    if (!w) return false;
    size_t n = wcslen(w);
    if (n < 4) return false;
    const wchar_t *e = w + n - 4;
    return _wcsicmp(e, L".exe") == 0 || _wcsicmp(e, L".bat") == 0 ||
           _wcsicmp(e, L".cmd") == 0 || _wcsicmp(e, L".com") == 0;
}

static void fill_stat_from_bhfi(const BY_HANDLE_FILE_INFORMATION *info, bool is_symlink, bool is_exe, vt_win_stat_t *out) {
    memset(out, 0, sizeof(*out));
    out->dev = info->dwVolumeSerialNumber;
    out->ino = ((uint64_t)info->nFileIndexHigh << 32) | (uint64_t)info->nFileIndexLow;
    out->nlink = (uint16_t)(info->nNumberOfLinks > 0xffff ? 0xffff : (info->nNumberOfLinks ? info->nNumberOfLinks : 1));
    uint16_t perm = (info->dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0555 : 0755;
    if (is_symlink) {
        out->mode = (uint16_t)(VT_S_IFLNK | 0777);
    } else if (info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        out->mode = (uint16_t)(VT_S_IFDIR | perm);
    } else {
        uint16_t fperm = is_exe ? perm : ((info->dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0644);
        out->mode = (uint16_t)(VT_S_IFREG | fperm);
    }
    filetime_to_unix(info->ftLastAccessTime, &out->atime_sec, &out->atime_nsec);
    filetime_to_unix(info->ftLastWriteTime,  &out->mtime_sec, &out->mtime_nsec);
    filetime_to_unix(info->ftLastWriteTime,  &out->ctime_sec, &out->ctime_nsec);
    filetime_to_unix(info->ftCreationTime,   &out->birth_sec, &out->birth_nsec);
    out->size = (int64_t)(((uint64_t)info->nFileSizeHigh << 32) | (uint64_t)info->nFileSizeLow);
    out->blocks = (out->size + 511) / 512;
    out->blksize = 4096;
}

int32_t vt_win_stat(const uint8_t *path, size_t path_len, int32_t follow, vt_win_stat_t *out) {
    vt_ensure_init();
    if (!out) return -VT_EFAULT;
    if (!path || path_len == 0) return -VT_ENOENT;
    for (size_t i = 0; i < path_len; ++i) {
        if (path[i] == 0) return -VT_ENOENT;
    }
    wchar_t *wpath = utf8_path_to_wide(path, path_len);
    if (!wpath) return -VT_ENOMEM;

    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE h = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        // Fallback to GetFileAttributesExW for locked system files (e.g. pagefile).
        WIN32_FILE_ATTRIBUTE_DATA fad;
        DWORD err = GetLastError();
        if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) {
            free(wpath);
            return -win32_err_to_mac(err);
        }
        BY_HANDLE_FILE_INFORMATION bhfi;
        memset(&bhfi, 0, sizeof(bhfi));
        bhfi.dwFileAttributes = fad.dwFileAttributes;
        bhfi.ftCreationTime = fad.ftCreationTime;
        bhfi.ftLastAccessTime = fad.ftLastAccessTime;
        bhfi.ftLastWriteTime = fad.ftLastWriteTime;
        bhfi.nFileSizeHigh = fad.nFileSizeHigh;
        bhfi.nFileSizeLow = fad.nFileSizeLow;
        bhfi.nNumberOfLinks = 1;
        bool is_lnk = !follow && (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
        fill_stat_from_bhfi(&bhfi, is_lnk, has_exe_suffix(wpath), out);
        free(wpath);
        return 0;
    }
    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = GetFileInformationByHandle(h, &info);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    bool is_exe = has_exe_suffix(wpath);
    free(wpath);
    if (!ok) return -win32_err_to_mac(err);
    bool is_lnk = !follow && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    fill_stat_from_bhfi(&info, is_lnk, is_exe, out);
    return 0;
}

int32_t vt_win_stat_open(int32_t fd, vt_win_stat_t *out) {
    vt_ensure_init();
    if (!out) return -VT_EFAULT;
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    memset(out, 0, sizeof(*out));
    out->blksize = 4096;
    out->nlink = 1;
    if (e.kind == VT_FD_SOCKET) {
        out->mode = (uint16_t)(VT_S_IFSOCK | 0666);
        return 0;
    }
    if (e.kind == VT_FD_PIPE) {
        out->mode = (uint16_t)(VT_S_IFIFO | 0666);
        return 0;
    }
    if (e.kind == VT_FD_FILE) {
        DWORD ft = GetFileType(e.h);
        if (ft == FILE_TYPE_CHAR) {
            out->mode = (uint16_t)(VT_S_IFCHR | 0666);
            return 0;
        }
        BY_HANDLE_FILE_INFORMATION info;
        if (!GetFileInformationByHandle(e.h, &info)) {
            return -win32_err_to_mac(GetLastError());
        }
        fill_stat_from_bhfi(&info, false, false, out);
        return 0;
    }
    return -VT_EBADF;
}

int32_t vt_win_unlink(const uint8_t *path, size_t path_len) {
    vt_ensure_init();
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    BOOL ok = DeleteFileW(w);
    if (!ok) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            DWORD attr = GetFileAttributesW(w);
            if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
                SetFileAttributesW(w, attr & ~FILE_ATTRIBUTE_READONLY);
                ok = DeleteFileW(w);
                if (!ok) err = GetLastError();
            }
        }
        if (!ok) { free(w); return -win32_err_to_mac(err); }
    }
    free(w);
    return 0;
}

int32_t vt_win_rename(const uint8_t *from, size_t from_len, const uint8_t *to, size_t to_len) {
    vt_ensure_init();
    wchar_t *wf = utf8_path_to_wide(from, from_len);
    wchar_t *wt = utf8_path_to_wide(to, to_len);
    if (!wf || !wt) { free(wf); free(wt); return -VT_ENOMEM; }
    BOOL ok = MoveFileExW(wf, wt, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    DWORD err = ok ? 0 : GetLastError();
    free(wf); free(wt);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_mkdir(const uint8_t *path, size_t path_len, uint32_t mode) {
    vt_ensure_init();
    (void)mode;
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    BOOL ok = CreateDirectoryW(w, NULL);
    DWORD err = ok ? 0 : GetLastError();
    free(w);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_rmdir(const uint8_t *path, size_t path_len) {
    vt_ensure_init();
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    BOOL ok = RemoveDirectoryW(w);
    DWORD err = ok ? 0 : GetLastError();
    free(w);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_chmod(const uint8_t *path, size_t path_len, uint32_t mode) {
    vt_ensure_init();
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    DWORD attr = GetFileAttributesW(w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        free(w);
        return -win32_err_to_mac(err);
    }
    if ((mode & 0222u) == 0) attr |= FILE_ATTRIBUTE_READONLY;
    else attr &= ~FILE_ATTRIBUTE_READONLY;
    BOOL ok = SetFileAttributesW(w, attr);
    DWORD err = ok ? 0 : GetLastError();
    free(w);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_link(const uint8_t *from, size_t from_len, const uint8_t *to, size_t to_len) {
    vt_ensure_init();
    wchar_t *wf = utf8_path_to_wide(from, from_len);
    wchar_t *wt = utf8_path_to_wide(to, to_len);
    if (!wf || !wt) { free(wf); free(wt); return -VT_ENOMEM; }
    BOOL ok = CreateHardLinkW(wt, wf, NULL);
    DWORD err = ok ? 0 : GetLastError();
    free(wf); free(wt);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_symlink(const uint8_t *target, size_t target_len, const uint8_t *at, size_t at_len) {
    vt_ensure_init();
    wchar_t *wt = utf8_path_to_wide(target, target_len);
    wchar_t *wa = utf8_path_to_wide(at, at_len);
    if (!wt || !wa) { free(wt); free(wa); return -VT_ENOMEM; }
    DWORD flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    DWORD attr = GetFileAttributesW(wt);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    }
    BOOL ok = CreateSymbolicLinkW(wa, wt, flags);
    DWORD err = ok ? 0 : GetLastError();
    free(wt); free(wa);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_read_link(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    DWORD attr = GetFileAttributesW(w);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        free(w);
        return -win32_err_to_mac(err);
    }
    if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        free(w);
        return -VT_EINVAL;
    }
    HANDLE h = CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -win32_err_to_mac(GetLastError());
    wchar_t target[1024];
    DWORD n = GetFinalPathNameByHandleW(h, target, 1024, FILE_NAME_NORMALIZED);
    DWORD err = n == 0 ? GetLastError() : 0;
    CloseHandle(h);
    if (n == 0 || n >= 1024) return err ? -win32_err_to_mac(err) : -VT_ENAMETOOLONG;
    const wchar_t *start = target;
    if (wcsncmp(start, L"\\\\?\\UNC\\", 8) == 0) {
        // Leave as UNC path `\\server\share`
        target[6] = L'\\';
        start = target + 6;
    } else if (wcsncmp(start, L"\\\\?\\", 4) == 0) {
        start += 4;
    }
    int len = wide_to_utf8_buf(start, (int)wcslen(start), out, cap);
    if (len < 0) return -VT_ERANGE;
    if (out_len) *out_len = (size_t)len;
    return 0;
}

int32_t vt_win_set_times(const uint8_t *path, size_t path_len, int64_t read_ns, int64_t changed_ns) {
    vt_ensure_init();
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    HANDLE h = CreateFileW(w, FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -win32_err_to_mac(GetLastError());
    FILETIME at = unix_ns_to_filetime(read_ns);
    FILETIME mt = unix_ns_to_filetime(changed_ns);
    BOOL ok = SetFileTime(h, NULL, &at, &mt);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    return ok ? 0 : -win32_err_to_mac(err);
}

int32_t vt_win_mkfifo(const uint8_t *path, size_t path_len, uint32_t mode) {
    vt_ensure_init();
    (void)path; (void)path_len; (void)mode;
    return -VT_ENOSYS;
}

int32_t vt_win_list(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    wchar_t *w = utf8_path_to_wide(path, path_len);
    if (!w) return -VT_ENOMEM;
    size_t wlen = wcslen(w);
    wchar_t *pattern = (wchar_t *)malloc((wlen + 4) * sizeof(wchar_t));
    if (!pattern) { free(w); return -VT_ENOMEM; }
    memcpy(pattern, w, wlen * sizeof(wchar_t));
    if (wlen > 0 && pattern[wlen - 1] != L'\\') pattern[wlen++] = L'\\';
    pattern[wlen++] = L'*';
    pattern[wlen] = L'\0';
    free(w);

    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) return 0;
        return -win32_err_to_mac(err);
    }
    size_t pos = 0;
    bool overflow = false;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        uint8_t dtype = 8; // DT_REG
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) dtype = 10; // DT_LNK
        else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) dtype = 4; // DT_DIR

        int need = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, NULL, 0, NULL, NULL);
        if (need <= 0) continue; // includes NUL
        if (pos + 1 + (size_t)need > cap) {
            overflow = true;
            pos += 1 + (size_t)need;
            continue;
        }
        out[pos++] = dtype;
        WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, (char *)(out + pos), need, NULL, NULL);
        pos += (size_t)need;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (out_len) *out_len = pos;
    return overflow ? -VT_ERANGE : 0;
}

int32_t vt_win_cwd(uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    wchar_t w[1024];
    DWORD n = GetCurrentDirectoryW(1024, w);
    if (n == 0 || n >= 1024) return -VT_ERANGE;
    int got = wide_to_utf8_buf(w, (int)n, out, cap);
    if (got < 0) { if (out_len) *out_len = (size_t)(-got); return -VT_ERANGE; }
    if (out_len) *out_len = (size_t)got;
    return 0;
}

int32_t vt_win_self_path(uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    wchar_t w[1024];
    DWORD n = GetModuleFileNameW(NULL, w, 1024);
    if (n == 0 || n >= 1024) return -VT_ERANGE;
    // Emit "/C:/..." (leading '/' + forward slashes) so POSIX wsutil_filesystem
    // recognizes it as an absolute path and locates sibling binaries without warning.
    bool add_lead = (n >= 2 && ((w[0] >= L'A' && w[0] <= L'Z') || (w[0] >= L'a' && w[0] <= L'z')) && w[1] == L':');
    size_t off = 0;
    if (add_lead) {
        if (cap < 1) { if (out_len) *out_len = 1; return -VT_ERANGE; }
        out[0] = '/';
        off = 1;
    }
    int got = wide_to_utf8_buf(w, (int)n, out + off, cap - off);
    if (got < 0) { if (out_len) *out_len = off + (size_t)(-got); return -VT_ERANGE; }
    for (size_t i = off; i < off + (size_t)got; ++i) {
        if (out[i] == '\\') out[i] = '/';
    }
    if (out_len) *out_len = off + (size_t)got;
    return 0;
}

int32_t vt_win_pid(void) {
    return (int32_t)GetCurrentProcessId();
}

uint64_t vt_win_cpu_count(void) {
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n > 0 ? (uint64_t)n : 1ULL;
}

int32_t vt_win_system_name(uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    char host[256] = "localhost";
    DWORD hlen = sizeof(host);
    GetComputerNameA(host, &hlen);
    const char *sys = "Windows";
    const char *rel = "10.0";
    const char *ver = "Windows x64";
    const char *mach = "x86_64";
    const char *fields[5] = { sys, host, rel, ver, mach };
    size_t pos = 0;
    for (int i = 0; i < 5; ++i) {
        size_t fl = strlen(fields[i]) + 1;
        if (pos + fl > cap) return -VT_ERANGE;
        memcpy(out + pos, fields[i], fl);
        pos += fl;
    }
    if (out_len) *out_len = pos;
    return 0;
}

int32_t vt_win_setting(const uint8_t *name, size_t name_len, uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    if (!name || name_len == 0) return -VT_ENOENT;
    size_t n = name_len;
    while (n > 0 && name[n - 1] == 0) --n;
    if (n == 0 || n >= 128) return -VT_ENOENT;
    char key[128];
    memcpy(key, name, n);
    key[n] = '\0';

    if (strcmp(key, "hw.memsize") == 0 || strcmp(key, "hw.physmem") == 0) {
        MEMORYSTATUSEX ms;
        ms.dwLength = sizeof(ms);
        if (!GlobalMemoryStatusEx(&ms)) return -win32_err_to_mac(GetLastError());
        uint64_t v = (uint64_t)(ms.ullTotalPhys & ~4095ULL);
        if (v == 0) v = (uint64_t)ms.ullTotalPhys;
        if (cap < 8) { if (out_len) *out_len = 8; return -VT_ERANGE; }
        memcpy(out, &v, 8);
        if (out_len) *out_len = 8;
        return 0;
    }
    if (strcmp(key, "hw.ncpu") == 0) {
        uint32_t cpus = (uint32_t)vt_win_cpu_count();
        if (cap < 4) { if (out_len) *out_len = 4; return -VT_ERANGE; }
        memcpy(out, &cpus, 4);
        if (out_len) *out_len = 4;
        return 0;
    }
    if (strcmp(key, "machdep.cpu.brand_string") == 0) {
        char buf[256] = "x86_64";
        DWORD sz = (DWORD)sizeof(buf);
        LSTATUS st = RegGetValueA(
            HKEY_LOCAL_MACHINE,
            "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
            "ProcessorNameString",
            RRF_RT_REG_SZ,
            NULL,
            buf,
            &sz);
        if (st != ERROR_SUCCESS || buf[0] == '\0') {
            memcpy(buf, "x86_64", 7);
        }
        size_t len = strlen(buf) + 1;
        if (cap < len) { if (out_len) *out_len = len; return -VT_ERANGE; }
        memcpy(out, buf, len);
        if (out_len) *out_len = len;
        return 0;
    }
    const char *str_val = NULL;
    char host[256];
    if (strcmp(key, "kern.ostype") == 0) str_val = "Windows";
    else if (strcmp(key, "kern.osrelease") == 0) str_val = "10.0";
    else if (strcmp(key, "kern.version") == 0) str_val = "Windows x64";
    else if (strcmp(key, "hw.machine") == 0) str_val = "x86_64";
    else if (strcmp(key, "kern.hostname") == 0) {
        DWORD hlen = (DWORD)sizeof(host);
        if (GetComputerNameA(host, &hlen)) str_val = host;
        else str_val = "localhost";
    }
    if (str_val) {
        size_t len = strlen(str_val) + 1;
        if (cap < len) { if (out_len) *out_len = len; return -VT_ERANGE; }
        memcpy(out, str_val, len);
        if (out_len) *out_len = len;
        return 0;
    }
    return -VT_ENOENT;
}

// ---------------------------------------------------------------------------
// Windows Timezone -> POSIX TZ string (e.g. "EST5EDT,M3.2.0/2,M11.1.0/2")
// ---------------------------------------------------------------------------

static void format_tz_offset(int32_t bias_min, char *buf, size_t cap) {
    // POSIX TZ offset sign is positive WEST of UTC, matching Windows Bias.
    int neg = bias_min < 0;
    int abs_m = neg ? -bias_min : bias_min;
    int h = abs_m / 60;
    int m = abs_m % 60;
    if (m == 0) snprintf(buf, cap, "%s%d", neg ? "-" : "", h);
    else snprintf(buf, cap, "%s%d:%02d", neg ? "-" : "", h, m);
}

static void make_tz_abbr(const WCHAR *wname, int32_t bias_min, char *out, size_t cap) {
    // Extract uppercase initials (e.g. "Eastern Standard Time" -> "EST"); fallback to numeric <+HH>/< -HH >.
    size_t k = 0;
    for (size_t i = 0; wname[i] && k + 1 < cap && k < 5; ++i) {
        if (wname[i] >= L'A' && wname[i] <= L'Z') {
            out[k++] = (char)wname[i];
        }
    }
    if (k >= 3) {
        out[k] = '\0';
        return;
    }
    int east = -bias_min;
    char sign = east >= 0 ? '+' : '-';
    int a = east >= 0 ? east : -east;
    snprintf(out, cap, "<%c%02d%02d>", sign, a / 60, a % 60);
}

int32_t vt_win_tz_posix(uint8_t *out, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    DYNAMIC_TIME_ZONE_INFORMATION dtzi;
    memset(&dtzi, 0, sizeof(dtzi));
    DWORD res = GetDynamicTimeZoneInformation(&dtzi);
    if (res == TIME_ZONE_ID_INVALID) return -VT_EINVAL;

    int32_t std_bias = (int32_t)(dtzi.Bias + dtzi.StandardBias);
    char std_abbr[16], std_off[16];
    make_tz_abbr(dtzi.StandardName, std_bias, std_abbr, sizeof(std_abbr));
    format_tz_offset(std_bias, std_off, sizeof(std_off));

    char tz[128];
    if (dtzi.DaylightDate.wMonth != 0 && dtzi.StandardDate.wMonth != 0 && dtzi.DaylightBias != 0) {
        int32_t dst_bias = (int32_t)(dtzi.Bias + dtzi.DaylightBias);
        char dst_abbr[16], dst_off[16];
        make_tz_abbr(dtzi.DaylightName, dst_bias, dst_abbr, sizeof(dst_abbr));
        format_tz_offset(dst_bias, dst_off, sizeof(dst_off));
        int s_week = dtzi.DaylightDate.wDay >= 5 ? 5 : (int)dtzi.DaylightDate.wDay;
        int e_week = dtzi.StandardDate.wDay >= 5 ? 5 : (int)dtzi.StandardDate.wDay;
        snprintf(tz, sizeof(tz), "%s%s%s%s,M%u.%d.%u/%u:%02u:%02u,M%u.%d.%u/%u:%02u:%02u",
            std_abbr, std_off, dst_abbr, dst_off,
            (unsigned)dtzi.DaylightDate.wMonth, s_week, (unsigned)dtzi.DaylightDate.wDayOfWeek,
            (unsigned)dtzi.DaylightDate.wHour, (unsigned)dtzi.DaylightDate.wMinute, (unsigned)dtzi.DaylightDate.wSecond,
            (unsigned)dtzi.StandardDate.wMonth, e_week, (unsigned)dtzi.StandardDate.wDayOfWeek,
            (unsigned)dtzi.StandardDate.wHour, (unsigned)dtzi.StandardDate.wMinute, (unsigned)dtzi.StandardDate.wSecond);
    } else {
        snprintf(tz, sizeof(tz), "%s%s", std_abbr, std_off);
    }
    size_t n = strlen(tz);
    if (n > cap) return -VT_ERANGE;
    memcpy(out, tz, n);
    if (out_len) *out_len = n;
    return 0;
}

// ---------------------------------------------------------------------------
// Pipes & Sockets (macOS sockaddr layout <-> Winsock sockaddr layout)
// ---------------------------------------------------------------------------

static int32_t mac_to_win_family(int32_t f) {
    if (f == 30) return AF_INET6;
    return f;
}

static uint8_t win_to_mac_family(int f) {
    if (f == AF_INET6) return 30;
    return (uint8_t)f;
}

static int mac_to_win_sockaddr(const uint8_t *mac, size_t len, struct sockaddr_storage *out, int *out_len) {
    memset(out, 0, sizeof(*out));
    if (!mac || len < 4) return -VT_EINVAL;
    uint8_t fam = mac[1];
    if (fam == 2 && len >= 16) {
        struct sockaddr_in *a = (struct sockaddr_in *)out;
        a->sin_family = AF_INET;
        memcpy(&a->sin_port, mac + 2, 2);
        memcpy(&a->sin_addr, mac + 4, 4);
        *out_len = (int)sizeof(*a);
        return 0;
    }
    if (fam == 30 && len >= 28) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)out;
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_port, mac + 2, 2);
        memcpy(&a->sin6_flowinfo, mac + 4, 4);
        memcpy(&a->sin6_addr, mac + 8, 16);
        memcpy(&a->sin6_scope_id, mac + 24, 4);
        *out_len = (int)sizeof(*a);
        return 0;
    }
    return -VT_EAFNOSUPPORT;
}

static size_t win_to_mac_sockaddr(const struct sockaddr *sa, int salen, uint8_t *out, size_t cap) {
    if (!sa || salen < 2) return 0;
    if (sa->sa_family == AF_INET && salen >= (int)sizeof(struct sockaddr_in) && cap >= 16) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        memset(out, 0, 16);
        out[0] = 16;
        out[1] = 2;
        memcpy(out + 2, &a->sin_port, 2);
        memcpy(out + 4, &a->sin_addr, 4);
        return 16;
    }
    if (sa->sa_family == AF_INET6 && salen >= (int)sizeof(struct sockaddr_in6) && cap >= 28) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        memset(out, 0, 28);
        out[0] = 28;
        out[1] = 30;
        memcpy(out + 2, &a->sin6_port, 2);
        memcpy(out + 4, &a->sin6_flowinfo, 4);
        memcpy(out + 8, &a->sin6_addr, 16);
        memcpy(out + 24, &a->sin6_scope_id, 4);
        return 28;
    }
    return 0;
}

int32_t vt_win_pipe(int32_t *out_r, int32_t *out_w) {
    vt_ensure_init();
    if (!out_r || !out_w) return -VT_EFAULT;
    HANDLE hr = INVALID_HANDLE_VALUE, hw = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&hr, &hw, NULL, 65536)) return -win32_err_to_mac(GetLastError());
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t r = alloc_fd_locked(3, VT_FD_PIPE, hr, INVALID_SOCKET, VT_O_RDONLY, 1, 0);
    int32_t w = (r >= 0) ? alloc_fd_locked(3, VT_FD_PIPE, hw, INVALID_SOCKET, VT_O_WRONLY, 1, 1) : -VT_EMFILE;
    if (w < 0 && r >= 0) {
        g_fds[r].kind = VT_FD_NONE;
        g_fds[r].h = INVALID_HANDLE_VALUE;
    }
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (r < 0 || w < 0) {
        CloseHandle(hr);
        CloseHandle(hw);
        return r < 0 ? r : w;
    }
    *out_r = r;
    *out_w = w;
    return 0;
}

int32_t vt_win_socket_pair(int32_t *out_a, int32_t *out_b) {
    vt_ensure_init();
    if (!out_a || !out_b) return -VT_EFAULT;
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lst == INVALID_SOCKET) return -wsa_err_to_mac(WSAGetLastError());
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(lst, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lst, 1) != 0) {
        int e = WSAGetLastError();
        closesocket(lst);
        return -wsa_err_to_mac(e);
    }
    int slen = sizeof(sin);
    if (getsockname(lst, (struct sockaddr *)&sin, &slen) != 0) {
        int e = WSAGetLastError();
        closesocket(lst);
        return -wsa_err_to_mac(e);
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) {
        int e = WSAGetLastError();
        closesocket(lst);
        return -wsa_err_to_mac(e);
    }
    if (connect(c, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        int e = WSAGetLastError();
        closesocket(c);
        closesocket(lst);
        return -wsa_err_to_mac(e);
    }
    SOCKET a = accept(lst, NULL, NULL);
    int aerr = (a == INVALID_SOCKET) ? WSAGetLastError() : 0;
    closesocket(lst);
    if (a == INVALID_SOCKET) {
        closesocket(c);
        return -wsa_err_to_mac(aerr);
    }
    int one = 1;
    setsockopt(a, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));

    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t fa = alloc_fd_locked(3, VT_FD_SOCKET, INVALID_HANDLE_VALUE, a, VT_O_RDWR, 1, 0);
    int32_t fb = (fa >= 0) ? alloc_fd_locked(3, VT_FD_SOCKET, INVALID_HANDLE_VALUE, c, VT_O_RDWR, 1, 0) : -VT_EMFILE;
    if (fb < 0 && fa >= 0) {
        g_fds[fa].kind = VT_FD_NONE;
        g_fds[fa].s = INVALID_SOCKET;
    }
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (fa < 0 || fb < 0) {
        closesocket(a);
        closesocket(c);
        return fa < 0 ? fa : fb;
    }
    *out_a = fa;
    *out_b = fb;
    return 0;
}

int32_t vt_win_socket(int32_t family, int32_t kind, int32_t proto) {
    vt_ensure_init();
    int wf = mac_to_win_family(family);
    SOCKET s = socket(wf, kind, proto);
    if (s == INVALID_SOCKET) return -wsa_err_to_mac(WSAGetLastError());
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t fd = alloc_fd_locked(3, VT_FD_SOCKET, INVALID_HANDLE_VALUE, s, VT_O_RDWR, 1, 0);
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (fd < 0) { closesocket(s); return fd; }
    return fd;
}

int32_t vt_win_bind(int32_t fd, const uint8_t *at, size_t at_len) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    struct sockaddr_storage ss; int slen = 0;
    int rc = mac_to_win_sockaddr(at, at_len, &ss, &slen);
    if (rc < 0) return rc;
    return bind(e.s, (struct sockaddr *)&ss, slen) == 0 ? 0 : -wsa_err_to_mac(WSAGetLastError());
}

int32_t vt_win_connect(int32_t fd, const uint8_t *to, size_t to_len) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    struct sockaddr_storage ss; int slen = 0;
    int rc = mac_to_win_sockaddr(to, to_len, &ss, &slen);
    if (rc < 0) return rc;
    if (connect(e.s, (struct sockaddr *)&ss, slen) == 0) return 0;
    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK) return -VT_EINPROGRESS;
    return -wsa_err_to_mac(err);
}

int32_t vt_win_listen(int32_t fd, int32_t waiting) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    return listen(e.s, waiting) == 0 ? 0 : -wsa_err_to_mac(WSAGetLastError());
}

int32_t vt_win_accept(int32_t fd, uint8_t *from, size_t from_cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    struct sockaddr_storage ss; int slen = sizeof(ss);
    SOCKET s = accept(e.s, (struct sockaddr *)&ss, &slen);
    if (s == INVALID_SOCKET) return -wsa_err_to_mac(WSAGetLastError());
    AcquireSRWLockExclusive(&g_fd_lock);
    int32_t nfd = alloc_fd_locked(3, VT_FD_SOCKET, INVALID_HANDLE_VALUE, s, VT_O_RDWR, 1, 0);
    ReleaseSRWLockExclusive(&g_fd_lock);
    if (nfd < 0) { closesocket(s); return nfd; }
    if (from && from_cap > 0 && out_len) {
        *out_len = win_to_mac_sockaddr((struct sockaddr *)&ss, slen, from, from_cap);
    }
    return nfd;
}

int32_t vt_win_shutdown(int32_t fd, int32_t how) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    int wh = (how == 0) ? SD_RECEIVE : (how == 1) ? SD_SEND : SD_BOTH;
    return shutdown(e.s, wh) == 0 ? 0 : -wsa_err_to_mac(WSAGetLastError());
}

int32_t vt_win_socket_name(int32_t fd, int32_t other, uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    struct sockaddr_storage ss; int slen = sizeof(ss);
    int r = other ? getpeername(e.s, (struct sockaddr *)&ss, &slen)
                  : getsockname(e.s, (struct sockaddr *)&ss, &slen);
    if (r != 0) return -wsa_err_to_mac(WSAGetLastError());
    if (out_len) *out_len = win_to_mac_sockaddr((struct sockaddr *)&ss, slen, out, cap);
    return 0;
}

static bool map_sockopt(int32_t level, int32_t name, int *wl, int *wn) {
    if (level == 0xffff) {
        *wl = SOL_SOCKET;
        switch (name) {
        case 0x0004: *wn = SO_REUSEADDR; return true;
        case 0x0008: *wn = SO_KEEPALIVE; return true;
        case 0x0020: *wn = SO_BROADCAST; return true;
        case 0x0080: *wn = SO_LINGER;    return true;
        case 0x0100: *wn = SO_OOBINLINE; return true;
        case 0x0200: *wn = SO_REUSEADDR; return true; // SO_REUSEPORT fallback
        case 0x1001: *wn = SO_SNDBUF;    return true;
        case 0x1002: *wn = SO_RCVBUF;    return true;
        case 0x1007: *wn = SO_ERROR;     return true;
        case 0x1008: *wn = SO_TYPE;      return true;
        default:     return false;
        }
    }
    if (level == 41) { // IPPROTO_IPV6
        *wl = IPPROTO_IPV6;
        if (name == 27) { *wn = IPV6_V6ONLY; return true; }
        *wn = name;
        return true;
    }
    if (level == 6) { // IPPROTO_TCP
        *wl = IPPROTO_TCP;
        if (name == 1) { *wn = TCP_NODELAY; return true; }
        *wn = name;
        return true;
    }
    *wl = level;
    *wn = name;
    return true;
}

int32_t vt_win_set_option(int32_t fd, int32_t level, int32_t name, int32_t value) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    if (level == 0xffff && name == 0x1022) return 0; // SO_NOSIGPIPE no-op on Win32
    int wl = 0, wn = 0;
    if (!map_sockopt(level, name, &wl, &wn)) return -VT_ENOPROTOOPT;
    return setsockopt(e.s, wl, wn, (const char *)&value, sizeof(value)) == 0 ? 0 : -wsa_err_to_mac(WSAGetLastError());
}

int32_t vt_win_option(int32_t fd, int32_t level, int32_t name, uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    int wl = 0, wn = 0;
    if (!map_sockopt(level, name, &wl, &wn)) return -VT_ENOPROTOOPT;
    int len = cap > 128 ? 128 : (int)cap;
    if (getsockopt(e.s, wl, wn, (char *)out, &len) != 0) return -wsa_err_to_mac(WSAGetLastError());
    if (level == 0xffff && name == 0x1007 && len >= 4) {
        int32_t code = 0;
        memcpy(&code, out, 4);
        int32_t mapped = wsa_err_to_mac(code);
        memcpy(out, &mapped, 4);
    }
    if (out_len) *out_len = (size_t)len;
    return 0;
}

int64_t vt_win_send_to(int32_t fd, const uint8_t *b, size_t b_len, const uint8_t *to, size_t to_len) {
    vt_ensure_init();
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e) || e.kind != VT_FD_SOCKET) return -VT_EBADF;
    struct sockaddr_storage ss; int slen = 0;
    int rc = mac_to_win_sockaddr(to, to_len, &ss, &slen);
    if (rc < 0) return rc;
    int want = b_len > 0x7fffffffULL ? 0x7fffffff : (int)b_len;
    int r = sendto(e.s, (const char *)b, want, 0, (struct sockaddr *)&ss, slen);
    if (r == SOCKET_ERROR) return -wsa_err_to_mac(WSAGetLastError());
    return (int64_t)r;
}

int64_t vt_win_receive_from(int32_t fd, uint8_t *into, size_t into_len, uint8_t *from, size_t from_cap, size_t *from_len) {
    vt_ensure_init();
    if (from_len) *from_len = 0;
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return -VT_EBADF;
    if (e.kind != VT_FD_SOCKET) return vt_win_read(fd, into, into_len);
    struct sockaddr_storage ss; int slen = sizeof(ss);
    int want = into_len > 0x7fffffffULL ? 0x7fffffff : (int)into_len;
    int r = recvfrom(e.s, (char *)into, want, 0, (struct sockaddr *)&ss, &slen);
    if (r == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEMSGSIZE) {
            r = want;
        } else {
            return -wsa_err_to_mac(err);
        }
    }
    if (from && from_cap > 0 && from_len && slen > 0) {
        *from_len = win_to_mac_sockaddr((struct sockaddr *)&ss, slen, from, from_cap);
    }
    return (int64_t)r;
}

// ---------------------------------------------------------------------------
// Interfaces & DNS (`GetAdaptersAddresses`, `getaddrinfo`, `getnameinfo`)
// ---------------------------------------------------------------------------

static bool buf_put_u32(uint8_t *out, size_t cap, size_t *pos, uint32_t v) {
    if (*pos + 4 <= cap) memcpy(out + *pos, &v, 4);
    *pos += 4;
    return *pos <= cap;
}

static bool buf_put_bytes_len(uint8_t *out, size_t cap, size_t *pos, const uint8_t *data, size_t len) {
    buf_put_u32(out, cap, pos, (uint32_t)len);
    if (len > 0 && *pos + len <= cap) memcpy(out + *pos, data, len);
    *pos += len;
    return *pos <= cap;
}

static void make_prefix_mask(int family, uint8_t prefix, uint8_t *out, size_t *out_len) {
    if (family == AF_INET) {
        memset(out, 0, 16);
        out[0] = 16; out[1] = 2;
        uint32_t mask = prefix == 0 ? 0 : (prefix >= 32 ? 0xffffffffU : (~0U << (32 - prefix)));
        uint32_t net = htonl(mask);
        memcpy(out + 4, &net, 4);
        *out_len = 16;
    } else if (family == AF_INET6) {
        memset(out, 0, 28);
        out[0] = 28; out[1] = 30;
        for (int i = 0; i < 16; ++i) {
            int bits = (int)prefix - i * 8;
            if (bits >= 8) out[8 + i] = 0xff;
            else if (bits > 0) out[8 + i] = (uint8_t)(0xffu << (8 - bits));
        }
        *out_len = 28;
    } else {
        *out_len = 0;
    }
}

// Serialized format: repeated records of:
//   name_len:u32, name[name_len], flags:u32, addr_len:u32, addr[], mask_len:u32, mask[], other_len:u32, other[]
int32_t vt_win_interfaces(uint8_t *out, size_t cap, size_t *out_len) {
    vt_ensure_init();
    if (out_len) *out_len = 0;
    ULONG sz = 32768;
    IP_ADAPTER_ADDRESSES *addrs = (IP_ADAPTER_ADDRESSES *)malloc(sz);
    if (!addrs) return -VT_ENOMEM;
    ULONG flags_req = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags_req, NULL, addrs, &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        IP_ADAPTER_ADDRESSES *n = (IP_ADAPTER_ADDRESSES *)realloc(addrs, sz);
        if (!n) { free(addrs); return -VT_ENOMEM; }
        addrs = n;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags_req, NULL, addrs, &sz);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return -win32_err_to_mac(rc);
    }

    size_t pos = 0;
    for (IP_ADAPTER_ADDRESSES *a = addrs; a; a = a->Next) {
        uint32_t if_idx = a->IfIndex ? (uint32_t)a->IfIndex : (uint32_t)a->Ipv6IfIndex;
        char short_name[16];
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            snprintf(short_name, sizeof(short_name), "lo%u", (unsigned)(if_idx & 0xffffu));
        } else if (if_idx != 0) {
            snprintf(short_name, sizeof(short_name), "if%u", (unsigned)(if_idx & 0xffffu));
        } else {
            snprintf(short_name, sizeof(short_name), "if0");
        }
        size_t name_len = strlen(short_name);
        uint32_t if_flags = 0;
        if (a->OperStatus == IfOperStatusUp) if_flags |= 0x1u | 0x40u; // IFF_UP | IFF_RUNNING
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) if_flags |= 0x8u;  // IFF_LOOPBACK
        else if_flags |= 0x2u | 0x8000u;                              // IFF_BROADCAST | IFF_MULTICAST

        // Link-layer sockaddr_dl entry
        if (if_idx != 0) {
            uint8_t sdl[20];
            memset(sdl, 0, sizeof(sdl));
            sdl[0] = 20; sdl[1] = 18; // AF_LINK
            uint16_t idx = (uint16_t)(if_idx & 0xffffu);
            memcpy(sdl + 2, &idx, 2);
            sdl[4] = (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) ? 24 : 6; // IFT_LOOP : IFT_ETHER
            uint32_t alen = a->PhysicalAddressLength > 8 ? 8 : (uint32_t)a->PhysicalAddressLength;
            sdl[6] = (uint8_t)alen;
            if (alen > 0) memcpy(sdl + 8, a->PhysicalAddress, alen);
            buf_put_bytes_len(out, cap, &pos, (const uint8_t *)short_name, name_len);
            buf_put_u32(out, cap, &pos, if_flags);
            buf_put_bytes_len(out, cap, &pos, sdl, 20);
            buf_put_bytes_len(out, cap, &pos, NULL, 0);
            buf_put_bytes_len(out, cap, &pos, NULL, 0);
        }

        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            if (!u->Address.lpSockaddr) continue;
            uint8_t sa[32], mask[32];
            size_t salen = win_to_mac_sockaddr(u->Address.lpSockaddr, u->Address.iSockaddrLength, sa, sizeof(sa));
            if (salen == 0) continue;
            size_t mlen = 0;
            make_prefix_mask(u->Address.lpSockaddr->sa_family, u->OnLinkPrefixLength, mask, &mlen);
            buf_put_bytes_len(out, cap, &pos, (const uint8_t *)short_name, name_len);
            buf_put_u32(out, cap, &pos, if_flags);
            buf_put_bytes_len(out, cap, &pos, sa, salen);
            buf_put_bytes_len(out, cap, &pos, mask, mlen);
            buf_put_bytes_len(out, cap, &pos, NULL, 0);
        }
    }
    free(addrs);
    if (out_len) *out_len = pos;
    return (pos > cap) ? -VT_ERANGE : 0;
}

static int32_t map_gai_error(int e) {
    if (e == 0) return 0;
    switch (e) {
    case EAI_AGAIN:    return 2;
    case EAI_BADFLAGS: return 3;
    case EAI_FAIL:     return 4;
    case EAI_FAMILY:   return 5;
    case EAI_MEMORY:   return 6;
    case EAI_NONAME:   return 8;
    case EAI_SERVICE:  return 9;
    case EAI_SOCKTYPE: return 10;
    default:           return 8;
    }
}

// Serialized format: repeated records of:
//   family:u32, kind:u32, proto:u32, addr_len:u32, addr[], cname_len:u32, cname[]
int32_t vt_win_find_host(
    const uint8_t *node, size_t node_len,
    const uint8_t *service, size_t service_len,
    int32_t wish_flags, int32_t wish_family, int32_t wish_kind, int32_t wish_proto,
    uint8_t *out, size_t cap, size_t *out_len)
{
    vt_ensure_init();
    if (out_len) *out_len = 0;
    char node_buf[512], serv_buf[128];
    const char *np = NULL, *sp = NULL;
    if (node && node_len > 0) {
        size_t n = node_len;
        while (n > 0 && node[n - 1] == 0) --n;
        if (n > 0) {
            if (n >= sizeof(node_buf)) n = sizeof(node_buf) - 1;
            memcpy(node_buf, node, n); node_buf[n] = '\0';
            np = node_buf;
        }
    }
    if (service && service_len > 0) {
        size_t n = service_len;
        while (n > 0 && service[n - 1] == 0) --n;
        if (n > 0) {
            if (n >= sizeof(serv_buf)) n = sizeof(serv_buf) - 1;
            memcpy(serv_buf, service, n); serv_buf[n] = '\0';
            sp = serv_buf;
        }
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = (wish_flags & 1 ? AI_PASSIVE : 0) | (wish_flags & 2 ? AI_CANONNAME : 0) | (wish_flags & 4 ? AI_NUMERICHOST : 0);
    hints.ai_family = mac_to_win_family(wish_family);
    hints.ai_socktype = wish_kind;
    hints.ai_protocol = wish_proto;

    struct addrinfo *res = NULL;
    int e = getaddrinfo(np, sp, &hints, &res);
    if (e != 0) return map_gai_error(e);

    size_t pos = 0;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        uint8_t sa[32];
        size_t salen = win_to_mac_sockaddr(a->ai_addr, (int)a->ai_addrlen, sa, sizeof(sa));
        if (salen == 0) continue;
        const char *cn = a->ai_canonname ? a->ai_canonname : "";
        size_t cn_len = strlen(cn);
        uint32_t fam = (uint32_t)win_to_mac_family(a->ai_family);
        int st = a->ai_socktype;
        int pr = a->ai_protocol;
        if (st == 0 && pr == 0 && wish_kind == 0 && wish_proto == 0) {
            // Windows returns a single (0, 0) entry when socktype/protocol are unspecified;
            // expand to UDP + TCP to match POSIX/macOS getaddrinfo().
            static const int pairs[2][2] = { { 2, 17 }, { 1, 6 } };
            for (int k = 0; k < 2; ++k) {
                buf_put_u32(out, cap, &pos, fam);
                buf_put_u32(out, cap, &pos, (uint32_t)pairs[k][0]);
                buf_put_u32(out, cap, &pos, (uint32_t)pairs[k][1]);
                buf_put_bytes_len(out, cap, &pos, sa, salen);
                buf_put_bytes_len(out, cap, &pos, (const uint8_t *)(k == 0 ? cn : ""), k == 0 ? cn_len : 0);
            }
        } else {
            if (pr == 0) {
                if (st == 1) pr = 6;
                else if (st == 2) pr = 17;
            }
            buf_put_u32(out, cap, &pos, fam);
            buf_put_u32(out, cap, &pos, (uint32_t)st);
            buf_put_u32(out, cap, &pos, (uint32_t)pr);
            buf_put_bytes_len(out, cap, &pos, sa, salen);
            buf_put_bytes_len(out, cap, &pos, (const uint8_t *)cn, cn_len);
        }
    }
    freeaddrinfo(res);
    if (out_len) *out_len = pos;
    return (pos > cap) ? -VT_ERANGE : 0;
}

int32_t vt_win_name_host(
    const uint8_t *addr, size_t addr_len, int32_t flags,
    uint8_t *host, size_t host_cap, size_t *host_len,
    uint8_t *service, size_t service_cap, size_t *service_len)
{
    vt_ensure_init();
    if (host_len) *host_len = 0;
    if (service_len) *service_len = 0;
    struct sockaddr_storage ss; int slen = 0;
    if (mac_to_win_sockaddr(addr, addr_len, &ss, &slen) < 0) return 5; // EAI_FAMILY
    int wf = (flags & 2 ? NI_NUMERICHOST : 0) | (flags & 8 ? NI_NUMERICSERV : 0) | (flags & 16 ? NI_DGRAM : 0);
    char hbuf[1025] = {0}, sbuf[64] = {0};
    int e = getnameinfo((struct sockaddr *)&ss, slen, hbuf, sizeof(hbuf), sbuf, sizeof(sbuf), wf);
    if (e != 0) return map_gai_error(e);
    size_t hl = strlen(hbuf);
    size_t sl = strlen(sbuf);
    if (hl > host_cap) hl = host_cap;
    if (sl > service_cap) sl = service_cap;
    if (host && hl > 0) memcpy(host, hbuf, hl);
    if (service && sl > 0) memcpy(service, sbuf, sl);
    if (host_len) *host_len = hl;
    if (service_len) *service_len = sl;
    return 0;
}

// ---------------------------------------------------------------------------
// Signals & Unified poll()
// ---------------------------------------------------------------------------

int32_t vt_win_watch_signal(int32_t file, int32_t signal, int32_t how, uint32_t watched) {
    vt_ensure_init();
    AcquireSRWLockExclusive(&g_sig_lock);
    g_sig_watched = watched;
    if (signal > 0 && signal < 32) {
        if (how == 1) g_sig_ignored |= (1u << signal);
        else g_sig_ignored &= ~(1u << signal);
    }
    HANDLE ev = g_sig_event;
    if (!ev && file < 0 && how == 2) {
        ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_sig_event = ev;
    }
    ReleaseSRWLockExclusive(&g_sig_lock);

    if (file < 0 && how == 2) {
        if (!ev) return -VT_ENOMEM;
        AcquireSRWLockExclusive(&g_fd_lock);
        file = alloc_fd_locked(3, VT_FD_SIGNAL, ev, INVALID_SOCKET, VT_O_RDONLY | VT_O_NONBLOCK, 1, 0);
        ReleaseSRWLockExclusive(&g_fd_lock);
    }
    return file;
}

int32_t vt_win_next_signal(int32_t file) {
    vt_ensure_init();
    (void)file;
    LONG cur = InterlockedOr(&g_sig_pending, 0);
    if (cur == 0) return 0;
    for (int s = 1; s < 32; ++s) {
        if (cur & (1L << s)) {
            InterlockedAnd(&g_sig_pending, ~(1L << s));
            if (InterlockedOr(&g_sig_pending, 0) == 0) {
                AcquireSRWLockShared(&g_sig_lock);
                if (g_sig_event) ResetEvent(g_sig_event);
                ReleaseSRWLockShared(&g_sig_lock);
            }
            return s;
        }
    }
    return 0;
}

static uint16_t check_one_fd(int32_t fd, uint16_t events) {
    vt_fd_entry_t e;
    if (!get_fd_copy(fd, &e)) return 0x20u; // POLLNVAL
    uint16_t rev = 0;
    if (e.kind == VT_FD_FILE) {
        if (events & 0x01u) rev |= 0x01u;
        if (events & 0x04u) rev |= 0x04u;
        return rev;
    }
    if (e.kind == VT_FD_PIPE) {
        if (events & 0x01u) {
            DWORD avail = 0;
            if (!PeekNamedPipe(e.h, NULL, 0, NULL, &avail, NULL)) {
                DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) rev |= 0x10u | 0x01u; // POLLHUP | POLLIN
                else rev |= 0x08u; // POLLERR
            } else if (avail > 0) {
                rev |= 0x01u;
            }
        }
        if (events & 0x04u) rev |= 0x04u;
        return rev;
    }
    if (e.kind == VT_FD_SIGNAL) {
        if ((events & 0x01u) && InterlockedOr(&g_sig_pending, 0) != 0) rev |= 0x01u;
        return rev;
    }
    if (e.kind == VT_FD_NPCAP) {
        if ((events & 0x01u) && e.h && WaitForSingleObject(e.h, 0) == WAIT_OBJECT_0) rev |= 0x01u;
        return rev;
    }
    if (e.kind == VT_FD_SOCKET) {
        WSAPOLLFD pfd;
        pfd.fd = e.s;
        pfd.events = 0;
        pfd.revents = 0;
        if (events & 0x01u) pfd.events |= POLLRDNORM;
        if (events & 0x04u) pfd.events |= POLLWRNORM;
        int r = WSAPoll(&pfd, 1, 0);
        if (r > 0) {
            if (pfd.revents & (POLLRDNORM | POLLIN)) rev |= 0x01u;
            if (pfd.revents & (POLLWRNORM | POLLOUT)) rev |= 0x04u;
            if (pfd.revents & POLLERR) rev |= 0x08u;
            if (pfd.revents & POLLHUP) rev |= 0x10u;
            if (pfd.revents & POLLNVAL) rev |= 0x20u;
        }
        return rev;
    }
    return 0x20u;
}

static int64_t vt_qpc_us(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (int64_t)((now.QuadPart * 1000000LL) / (freq.QuadPart ? freq.QuadPart : 1LL));
}

int32_t vt_win_poll(uint8_t *list, size_t len, int32_t ms) {
    vt_ensure_init();
    size_t count = len / 8;
    int64_t deadline_us = (ms > 0) ? (vt_qpc_us() + (int64_t)ms * 1000LL) : 0;
    if (count == 0) {
        if (ms > 0) {
            for (;;) {
                int64_t left_us = deadline_us - vt_qpc_us();
                if (left_us <= 0) break;
                Sleep((DWORD)((left_us + 999) / 1000));
            }
        }
        return 0;
    }

    // Fast path 1: all open entries are sockets -> single WSAPoll call.
    bool all_sockets = true;
    bool all_events = true;
    size_t active = 0;
    for (size_t i = 0; i < count; ++i) {
        int32_t fd = 0;
        memcpy(&fd, list + i * 8, 4);
        list[i * 8 + 6] = 0;
        list[i * 8 + 7] = 0;
        if (fd < 0) continue;
        vt_fd_entry_t e;
        if (!get_fd_copy(fd, &e)) { all_sockets = false; all_events = false; continue; }
        active++;
        if (e.kind != VT_FD_SOCKET) all_sockets = false;
        if (e.kind != VT_FD_SIGNAL && e.kind != VT_FD_NPCAP) all_events = false;
    }

    if (all_sockets && active > 0 && count <= 64) {
        WSAPOLLFD pfds[64];
        size_t idx[64];
        size_t m = 0;
        for (size_t i = 0; i < count; ++i) {
            int32_t fd = 0; uint16_t ev = 0;
            memcpy(&fd, list + i * 8, 4);
            memcpy(&ev, list + i * 8 + 4, 2);
            if (fd < 0) continue;
            vt_fd_entry_t e;
            if (!get_fd_copy(fd, &e)) continue;
            pfds[m].fd = e.s;
            pfds[m].events = (SHORT)((ev & 0x01u ? POLLRDNORM : 0) | (ev & 0x04u ? POLLWRNORM : 0));
            pfds[m].revents = 0;
            idx[m] = i;
            m++;
        }
        for (;;) {
            int wait_ms = ms;
            if (ms > 0) {
                int64_t left_us = deadline_us - vt_qpc_us();
                if (left_us <= 0) return 0;
                wait_ms = (int)((left_us + 999) / 1000);
            }
            int r = WSAPoll(pfds, (ULONG)m, wait_ms);
            if (r < 0) return -wsa_err_to_mac(WSAGetLastError());
            if (r == 0) {
                if (ms <= 0 || vt_qpc_us() >= deadline_us) return 0;
                continue;
            }
            int32_t ready = 0;
            for (size_t k = 0; k < m; ++k) {
                uint16_t rev = 0;
                if (pfds[k].revents & (POLLRDNORM | POLLIN)) rev |= 0x01u;
                if (pfds[k].revents & (POLLWRNORM | POLLOUT)) rev |= 0x04u;
                if (pfds[k].revents & POLLERR) rev |= 0x08u;
                if (pfds[k].revents & POLLHUP) rev |= 0x10u;
                if (pfds[k].revents & POLLNVAL) rev |= 0x20u;
                if (rev) {
                    memcpy(list + idx[k] * 8 + 6, &rev, 2);
                    ready++;
                }
            }
            return ready;
        }
    }

    if (all_events && active > 0 && active <= MAXIMUM_WAIT_OBJECTS) {
        HANDLE hs[MAXIMUM_WAIT_OBJECTS];
        size_t idx[MAXIMUM_WAIT_OBJECTS];
        DWORD m = 0;
        for (size_t i = 0; i < count; ++i) {
            int32_t fd = 0;
            memcpy(&fd, list + i * 8, 4);
            if (fd < 0) continue;
            vt_fd_entry_t e;
            if (!get_fd_copy(fd, &e) || !e.h) continue;
            hs[m] = e.h;
            idx[m] = i;
            m++;
        }
        if (m > 0) {
            for (;;) {
                DWORD wait_ms = INFINITE;
                if (ms == 0) wait_ms = 0;
                else if (ms > 0) {
                    int64_t left_us = deadline_us - vt_qpc_us();
                    if (left_us <= 0) return 0;
                    wait_ms = (DWORD)((left_us + 999) / 1000);
                }
                DWORD wr = WaitForMultipleObjects(m, hs, FALSE, wait_ms);
                if (wr == WAIT_TIMEOUT) {
                    if (ms <= 0 || vt_qpc_us() >= deadline_us) return 0;
                    continue;
                }
                int32_t ready = 0;
                for (DWORD k = 0; k < m; ++k) {
                    if (WaitForSingleObject(hs[k], 0) == WAIT_OBJECT_0) {
                        uint16_t rev = 0x01u;
                        memcpy(list + idx[k] * 8 + 6, &rev, 2);
                        ready++;
                    }
                }
                return ready;
            }
        }
    }

    // General polling loop for pipes and mixed fd types.
    for (;;) {
        int32_t ready = 0;
        for (size_t i = 0; i < count; ++i) {
            int32_t fd = 0; uint16_t ev = 0;
            memcpy(&fd, list + i * 8, 4);
            memcpy(&ev, list + i * 8 + 4, 2);
            if (fd < 0) continue;
            uint16_t rev = check_one_fd(fd, ev);
            memcpy(list + i * 8 + 6, &rev, 2);
            if (rev != 0) ready++;
        }
        if (ready > 0 || ms == 0) return ready;
        if (ms > 0) {
            int64_t left_us = deadline_us - vt_qpc_us();
            if (left_us <= 0) return 0;
            DWORD s_ms = (DWORD)(left_us >= 2000 ? 2 : 1);
            Sleep(s_ms);
        } else {
            Sleep(2);
        }
    }
}

// ---------------------------------------------------------------------------
// Process Spawning (`CreateProcessW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`)
// ---------------------------------------------------------------------------

typedef struct wbuf {
    wchar_t *data;
    size_t len;
    size_t cap;
} wbuf_t;

static bool wbuf_push(wbuf_t *b, wchar_t ch) {
    if (b->len + 1 >= b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 256;
        wchar_t *n = (wchar_t *)realloc(b->data, ncap * sizeof(wchar_t));
        if (!n) return false;
        b->data = n;
        b->cap = ncap;
    }
    b->data[b->len++] = ch;
    b->data[b->len] = L'\0';
    return true;
}

static bool wbuf_push_str(wbuf_t *b, const wchar_t *s) {
    while (*s) {
        if (!wbuf_push(b, *s++)) return false;
    }
    return true;
}

static bool append_quoted_arg(wbuf_t *b, const wchar_t *arg) {
    bool need_quotes = (*arg == L'\0');
    for (const wchar_t *p = arg; *p; ++p) {
        if (*p == L' ' || *p == L'\t' || *p == L'\n' || *p == L'\v' || *p == L'"') {
            need_quotes = true;
            break;
        }
    }
    if (!need_quotes) return wbuf_push_str(b, arg);
    if (!wbuf_push(b, L'"')) return false;
    size_t bs = 0;
    for (const wchar_t *p = arg; *p; ++p) {
        if (*p == L'\\') {
            bs++;
        } else if (*p == L'"') {
            for (size_t i = 0; i < bs * 2 + 1; ++i) if (!wbuf_push(b, L'\\')) return false;
            if (!wbuf_push(b, L'"')) return false;
            bs = 0;
        } else {
            for (size_t i = 0; i < bs; ++i) if (!wbuf_push(b, L'\\')) return false;
            bs = 0;
            if (!wbuf_push(b, *p)) return false;
        }
    }
    for (size_t i = 0; i < bs * 2; ++i) if (!wbuf_push(b, L'\\')) return false;
    return wbuf_push(b, L'"');
}

static void record_child(int32_t pid, HANDLE hproc) {
    AcquireSRWLockExclusive(&g_child_lock);
    for (int i = 0; i < VT_MAX_CHILDREN; ++i) {
        if (!g_children[i].used) {
            g_children[i].used = 1;
            g_children[i].pid = pid;
            g_children[i].hproc = hproc;
            ReleaseSRWLockExclusive(&g_child_lock);
            return;
        }
    }
    ReleaseSRWLockExclusive(&g_child_lock);
    CloseHandle(hproc);
}

int32_t vt_win_spawn(
    const uint8_t *path, size_t path_len,
    const uint8_t *args_packed, size_t args_len,
    const uint8_t *env_packed, size_t env_len,
    const uint8_t *dir, size_t dir_len,
    const int32_t *files_pairs, size_t files_count)
{
    vt_ensure_init();
    if (!path || path_len == 0) return -VT_ENOENT;
    wchar_t *wapp = utf8_path_to_wide(path, path_len);
    if (!wapp) return -VT_ENOMEM;
    wchar_t *wdir = (dir && dir_len > 0) ? utf8_path_to_wide(dir, dir_len) : NULL;

    // Build command line from NUL-delimited UTF-8 args.
    wbuf_t cmd = {0};
    if (args_packed && args_len > 0) {
        size_t pos = 0;
        bool first = true;
        while (pos < args_len) {
            size_t end = pos;
            while (end < args_len && args_packed[end] != 0) end++;
            wchar_t *wa = utf8_to_wide(args_packed + pos, end - pos);
            if (!wa) { free(cmd.data); free(wapp); free(wdir); return -VT_ENOMEM; }
            if (!first) wbuf_push(&cmd, L' ');
            first = false;
            append_quoted_arg(&cmd, wa);
            free(wa);
            pos = end + 1;
        }
    } else {
        append_quoted_arg(&cmd, wapp);
    }

    // Prepare inheritable handles for stdio (0, 1, 2) and extra fds (>= 3 via VAMPTAP_INHERIT_FDS).
    HANDLE inherit_list[64];
    DWORD inherit_count = 0;
    HANDLE close_after[64];
    DWORD close_count = 0;

    HANDLE std_h[3] = {
        GetStdHandle(STD_INPUT_HANDLE),
        GetStdHandle(STD_OUTPUT_HANDLE),
        GetStdHandle(STD_ERROR_HANDLE),
    };
    bool std_set[3] = { false, false, false };
    wbuf_t inherit_env = {0};

    SECURITY_ATTRIBUTES sa_inh = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };

    size_t num_pairs = files_count / 2;
    for (size_t i = 0; i < num_pairs; ++i) {
        int32_t src_fd = files_pairs[i * 2];
        int32_t dst_fd = files_pairs[i * 2 + 1];
        HANDLE dup = INVALID_HANDLE_VALUE;
        wchar_t tag = L'F';

        if (src_fd < 0) {
            DWORD acc = (dst_fd == 0) ? GENERIC_READ : GENERIC_WRITE;
            dup = CreateFileW(L"NUL", acc, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa_inh, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (dup == INVALID_HANDLE_VALUE) {
                for (DWORD k = 0; k < close_count; ++k) CloseHandle(close_after[k]);
                free(inherit_env.data); free(cmd.data); free(wapp); free(wdir);
                return -win32_err_to_mac(GetLastError());
            }
            if (close_count < 64) close_after[close_count++] = dup;
        } else {
            vt_fd_entry_t e;
            if (!get_fd_copy(src_fd, &e)) {
                for (DWORD k = 0; k < close_count; ++k) CloseHandle(close_after[k]);
                free(inherit_env.data); free(cmd.data); free(wapp); free(wdir);
                return -VT_EBADF;
            }
            HANDLE raw = (e.kind == VT_FD_SOCKET) ? (HANDLE)e.s : e.h;
            if (e.kind == VT_FD_SOCKET) tag = L'S';
            else if (e.kind == VT_FD_PIPE) tag = e.pipe_write ? L'W' : L'P';
            if (!DuplicateHandle(GetCurrentProcess(), raw, GetCurrentProcess(), &dup, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
                for (DWORD k = 0; k < close_count; ++k) CloseHandle(close_after[k]);
                free(inherit_env.data); free(cmd.data); free(wapp); free(wdir);
                return -win32_err_to_mac(GetLastError());
            }
            if (close_count < 64) close_after[close_count++] = dup;
        }

        if (inherit_count < 64) inherit_list[inherit_count++] = dup;
        if (dst_fd >= 0 && dst_fd < 3) {
            std_h[dst_fd] = dup;
            std_set[dst_fd] = true;
        } else if (dst_fd >= 3) {
            wchar_t entry[64];
            swprintf(entry, 64, L"%s%d=%lc:%llx",
                inherit_env.len > 0 ? L"," : L"",
                (int)dst_fd, tag, (unsigned long long)(uintptr_t)dup);
            wbuf_push_str(&inherit_env, entry);
        }
    }

    // For untouched stdio handles 0..2, ensure inheritable duplicates are in the handle list.
    for (int fd = 0; fd < 3; ++fd) {
        if (!std_set[fd] && std_h[fd] && std_h[fd] != INVALID_HANDLE_VALUE) {
            HANDLE dup = INVALID_HANDLE_VALUE;
            if (DuplicateHandle(GetCurrentProcess(), std_h[fd], GetCurrentProcess(), &dup, 0, TRUE, DUPLICATE_SAME_ACCESS)) {
                std_h[fd] = dup;
                if (close_count < 64) close_after[close_count++] = dup;
                if (inherit_count < 64) inherit_list[inherit_count++] = dup;
            }
        }
    }

    // Build Unicode environment block if custom env or VAMPTAP_INHERIT_FDS is needed.
    wchar_t *env_block = NULL;
    if ((env_packed && env_len > 0) || inherit_env.len > 0) {
        wbuf_t eb = {0};
        if (env_packed && env_len > 0) {
            size_t pos = 0;
            while (pos < env_len) {
                size_t end = pos;
                while (end < env_len && env_packed[end] != 0) end++;
                if (end > pos) {
                    wchar_t *we = utf8_to_wide(env_packed + pos, end - pos);
                    if (we) {
                        if (_wcsnicmp(we, L"VAMPTAP_INHERIT_FDS=", 20) != 0) {
                            wbuf_push_str(&eb, we);
                            wbuf_push(&eb, L'\0');
                        }
                        free(we);
                    }
                }
                pos = end + 1;
            }
        } else {
            LPWCH cur = GetEnvironmentStringsW();
            if (cur) {
                for (const wchar_t *p = cur; *p; p += wcslen(p) + 1) {
                    if (_wcsnicmp(p, L"VAMPTAP_INHERIT_FDS=", 20) != 0) {
                        wbuf_push_str(&eb, p);
                        wbuf_push(&eb, L'\0');
                    }
                }
                FreeEnvironmentStringsW(cur);
            }
        }
        if (inherit_env.len > 0) {
            wbuf_push_str(&eb, L"VAMPTAP_INHERIT_FDS=");
            wbuf_push_str(&eb, inherit_env.data);
            wbuf_push(&eb, L'\0');
        }
        wbuf_push(&eb, L'\0'); // double-NUL terminator
        env_block = eb.data;
    }

    STARTUPINFOEXW si;
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = std_h[0];
    si.StartupInfo.hStdOutput = std_h[1];
    si.StartupInfo.hStdError = std_h[2];

    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    SIZE_T attr_size = 0;
    BOOL use_attrs = FALSE;
    if (inherit_count > 0) {
        InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
        attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
        if (attr_list && InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
            if (UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inherit_list, inherit_count * sizeof(HANDLE), NULL, NULL)) {
                si.lpAttributeList = attr_list;
                use_attrs = TRUE;
            }
        }
    }

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    DWORD creation = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
    if (use_attrs) creation |= EXTENDED_STARTUPINFO_PRESENT;

    BOOL ok = CreateProcessW(
        wapp,
        cmd.data,
        NULL,
        NULL,
        inherit_count > 0 ? TRUE : FALSE,
        creation,
        env_block,
        wdir,
        &si.StartupInfo,
        &pi);
    DWORD err = ok ? 0 : GetLastError();

    if (attr_list) {
        if (use_attrs) DeleteProcThreadAttributeList(attr_list);
        free(attr_list);
    }
    for (DWORD k = 0; k < close_count; ++k) CloseHandle(close_after[k]);
    free(env_block);
    free(inherit_env.data);
    free(cmd.data);
    free(wapp);
    free(wdir);

    if (!ok) return -win32_err_to_mac(err);
    CloseHandle(pi.hThread);
    int32_t pid = (int32_t)pi.dwProcessId;
    record_child(pid, pi.hProcess);
    return pid;
}

int32_t vt_win_wait(int32_t pid, int32_t how, int32_t *out_status) {
    vt_ensure_init();
    if (out_status) *out_status = 0;
    DWORD timeout = (how & 1) ? 0 : INFINITE; // WNOHANG == 1

    if (pid > 0) {
        HANDLE h = NULL;
        int slot = -1;
        AcquireSRWLockShared(&g_child_lock);
        for (int i = 0; i < VT_MAX_CHILDREN; ++i) {
            if (g_children[i].used && g_children[i].pid == pid) {
                h = g_children[i].hproc;
                slot = i;
                break;
            }
        }
        ReleaseSRWLockShared(&g_child_lock);
        if (!h) return -VT_ECHILD;

        DWORD wr = WaitForSingleObject(h, timeout);
        if (wr == WAIT_TIMEOUT) return 0;
        if (wr != WAIT_OBJECT_0) return -VT_ECHILD;

        DWORD code = 0;
        GetExitCodeProcess(h, &code);
        AcquireSRWLockExclusive(&g_child_lock);
        if (slot >= 0 && g_children[slot].used && g_children[slot].pid == pid) {
            g_children[slot].used = 0;
            g_children[slot].pid = 0;
            g_children[slot].hproc = NULL;
        }
        ReleaseSRWLockExclusive(&g_child_lock);
        CloseHandle(h);
        if (out_status) *out_status = (int32_t)((code & 0xffu) << 8);
        return pid;
    }

    // pid <= 0: wait for any child.
    HANDLE hs[MAXIMUM_WAIT_OBJECTS];
    int32_t pids[MAXIMUM_WAIT_OBJECTS];
    int slots[MAXIMUM_WAIT_OBJECTS];
    DWORD count = 0;
    AcquireSRWLockShared(&g_child_lock);
    for (int i = 0; i < VT_MAX_CHILDREN && count < MAXIMUM_WAIT_OBJECTS; ++i) {
        if (g_children[i].used) {
            hs[count] = g_children[i].hproc;
            pids[count] = g_children[i].pid;
            slots[count] = i;
            count++;
        }
    }
    ReleaseSRWLockShared(&g_child_lock);
    if (count == 0) return -VT_ECHILD;

    DWORD wr = WaitForMultipleObjects(count, hs, FALSE, timeout);
    if (wr == WAIT_TIMEOUT) return 0;
    if (wr < WAIT_OBJECT_0 || wr >= WAIT_OBJECT_0 + count) return -VT_ECHILD;
    DWORD k = wr - WAIT_OBJECT_0;
    DWORD code = 0;
    GetExitCodeProcess(hs[k], &code);
    AcquireSRWLockExclusive(&g_child_lock);
    if (g_children[slots[k]].used && g_children[slots[k]].pid == pids[k]) {
        g_children[slots[k]].used = 0;
        g_children[slots[k]].pid = 0;
        g_children[slots[k]].hproc = NULL;
    }
    ReleaseSRWLockExclusive(&g_child_lock);
    CloseHandle(hs[k]);
    if (out_status) *out_status = (int32_t)((code & 0xffu) << 8);
    return pids[k];
}

int32_t vt_win_kill(int32_t pid, int32_t signal) {
    vt_ensure_init();
    if (pid <= 0) return -VT_ESRCH;
    if (pid == (int32_t)GetCurrentProcessId()) {
        if (signal == 0) return 0;
        if (signal > 0 && signal < 32 && signal != 9) {
            AcquireSRWLockShared(&g_sig_lock);
            uint32_t watched = g_sig_watched;
            uint32_t ignored = g_sig_ignored;
            HANDLE ev = g_sig_event;
            if (watched & (1u << signal)) {
                InterlockedOr(&g_sig_pending, 1L << signal);
                if (ev) SetEvent(ev);
                ReleaseSRWLockShared(&g_sig_lock);
                return 0;
            }
            ReleaseSRWLockShared(&g_sig_lock);
            // Ignored signals (SIG_IGN) or POSIX default-ignore signals (SIGCHLD=20, SIGURG=23, SIGWINCH=28).
            if ((ignored & (1u << signal)) || signal == 20 || signal == 23 || signal == 28) {
                return 0;
            }
        }
    }
    HANDLE h = NULL;
    bool opened = false;
    AcquireSRWLockShared(&g_child_lock);
    for (int i = 0; i < VT_MAX_CHILDREN; ++i) {
        if (g_children[i].used && g_children[i].pid == pid) {
            h = g_children[i].hproc;
            break;
        }
    }
    ReleaseSRWLockShared(&g_child_lock);
    if (!h) {
        h = OpenProcess(signal == 0 ? PROCESS_QUERY_LIMITED_INFORMATION : PROCESS_TERMINATE, FALSE, (DWORD)pid);
        if (!h) return -VT_ESRCH;
        opened = true;
    }
    int32_t rc = 0;
    if (signal == 0) {
        DWORD code = 0;
        if (!GetExitCodeProcess(h, &code) || code != STILL_ACTIVE) rc = -VT_ESRCH;
    } else {
        if (!TerminateProcess(h, (UINT)(128 + (signal & 0x7f)))) {
            rc = -win32_err_to_mac(GetLastError());
        }
    }
    if (opened) CloseHandle(h);
    return rc;
}

void vt_win_leave(int32_t status) {
    ExitProcess((UINT)status);
}

#endif // _WIN32

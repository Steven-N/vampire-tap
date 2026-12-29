// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Windows GUI <-> Engine wire transport over loopback TCP socket pairs (`TCP_NODELAY`).
// Linked into `vamptap.exe` on Windows; peer SOCKET handles are passed to `vamptap_engine.dll`
// (`vt_engine_run_desk`), which adopts them into its own `rt_win.c` virtual fd table.

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>

static INIT_ONCE g_wire_init_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK wire_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    return TRUE;
}

static void wire_ensure_init(void) {
    InitOnceExecuteOnce(&g_wire_init_once, wire_init_cb, NULL, NULL);
}

int32_t vt_wire_pair(int64_t *out_a, int64_t *out_b) {
    wire_ensure_init();
    if (!out_a || !out_b) return -1;
    *out_a = -1;
    *out_b = -1;

    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lst == INVALID_SOCKET) return -1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;

    if (bind(lst, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(lst, 1) != 0) {
        closesocket(lst);
        return -1;
    }
    int slen = sizeof(sin);
    if (getsockname(lst, (struct sockaddr *)&sin, &slen) != 0) {
        closesocket(lst);
        return -1;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) {
        closesocket(lst);
        return -1;
    }
    if (connect(c, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        closesocket(c);
        closesocket(lst);
        return -1;
    }
    struct sockaddr_in peer_addr;
    int peer_len = sizeof(peer_addr);
    SOCKET a = accept(lst, (struct sockaddr *)&peer_addr, &peer_len);
    closesocket(lst);
    if (a == INVALID_SOCKET) {
        closesocket(c);
        return -1;
    }
    struct sockaddr_in client_addr;
    int client_len = sizeof(client_addr);
    if (getsockname(c, (struct sockaddr *)&client_addr, &client_len) != 0 ||
        peer_len != (int)sizeof(peer_addr) ||
        client_len != (int)sizeof(client_addr) ||
        peer_addr.sin_family != AF_INET ||
        client_addr.sin_family != AF_INET ||
        peer_addr.sin_addr.s_addr != client_addr.sin_addr.s_addr ||
        peer_addr.sin_port != client_addr.sin_port) {
        closesocket(a);
        closesocket(c);
        return -1;
    }
    int one = 1;
    setsockopt(a, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));

    *out_a = (int64_t)(uintptr_t)a;
    *out_b = (int64_t)(uintptr_t)c;
    return 0;
}

// Returns >= 0 bytes read (0 = EOF), -1 = EAGAIN/would-block, -2 = hard error.
int64_t vt_wire_read(int64_t h, uint8_t *buf, size_t len) {
    if (h < 0) return -2;
    if (len == 0) return 0;
    if (!buf) return -2;
    SOCKET s = (SOCKET)(uintptr_t)h;
    int want = len > 0x7fffffffULL ? 0x7fffffff : (int)len;
    int r = recv(s, (char *)buf, want, 0);
    if (r == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -1;
        return -2;
    }
    return (int64_t)r;
}

int64_t vt_wire_write(int64_t h, const uint8_t *buf, size_t len) {
    if (h < 0) return -2;
    if (len == 0) return 0;
    if (!buf) return -2;
    SOCKET s = (SOCKET)(uintptr_t)h;
    int want = len > 0x7fffffffULL ? 0x7fffffff : (int)len;
    int r = send(s, (const char *)buf, want, 0);
    if (r == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -1;
        return -2;
    }
    return (int64_t)r;
}

int32_t vt_wire_set_nonblock(int64_t h, int32_t on) {
    if (h < 0) return -1;
    SOCKET s = (SOCKET)(uintptr_t)h;
    u_long nb = on ? 1UL : 0UL;
    return ioctlsocket(s, FIONBIO, &nb) == 0 ? 0 : -1;
}

int32_t vt_wire_wait(int64_t h, int32_t ms) {
    if (h < 0) return -1;
    WSAPOLLFD pfd;
    pfd.fd = (SOCKET)(uintptr_t)h;
    pfd.events = POLLRDNORM;
    pfd.revents = 0;
    return WSAPoll(&pfd, 1, ms);
}

int32_t vt_wire_close(int64_t h) {
    if (h < 0) return 0;
    SOCKET s = (SOCKET)(uintptr_t)h;
    return closesocket(s) == 0 ? 0 : -1;
}

void vt_wire_stderr(const uint8_t *buf, size_t len) {
    if (!buf || len == 0) return;
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(h, buf, (DWORD)(len > 0x7fffffffULL ? 0x7fffffffULL : len), &wrote, NULL);
}

#endif // _WIN32

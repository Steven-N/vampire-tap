// Vampire Tap - network capture viewer
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Runtime-loaded Npcap (`%SystemRoot%\System32\Npcap\wpcap.dll`) backend for Windows live capture.
// Never statically links `wpcap.lib`: offline capture viewing works with zero Npcap dependency,
// and Npcap's license terms are fully respected.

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
#include <windows.h>

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Standard libpcap / Npcap ABI structs (Windows x64)
typedef struct np_pcap_t np_pcap_t;

struct np_timeval {
    long tv_sec;
    long tv_usec;
};

struct np_pkthdr {
    struct np_timeval ts;
    uint32_t caplen;
    uint32_t len;
};

struct np_stat {
    unsigned int ps_recv;
    unsigned int ps_drop;
    unsigned int ps_ifdrop;
};

struct np_bpf_insn {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct np_bpf_program {
    unsigned int bf_len;
    struct np_bpf_insn *bf_insns;
};

struct np_pcap_addr {
    struct np_pcap_addr *next;
    struct sockaddr *addr;
    struct sockaddr *netmask;
    struct sockaddr *broadaddr;
    struct sockaddr *dstaddr;
};

struct np_pcap_if {
    struct np_pcap_if *next;
    char *name;
    char *description;
    struct np_pcap_addr *addresses;
    uint32_t flags;
};

typedef int         (*fn_pcap_findalldevs)(struct np_pcap_if **, char *);
typedef void        (*fn_pcap_freealldevs)(struct np_pcap_if *);
typedef np_pcap_t  *(*fn_pcap_create)(const char *, char *);
typedef int         (*fn_pcap_set_snaplen)(np_pcap_t *, int);
typedef int         (*fn_pcap_set_promisc)(np_pcap_t *, int);
typedef int         (*fn_pcap_set_timeout)(np_pcap_t *, int);
typedef int         (*fn_pcap_set_buffer_size)(np_pcap_t *, int);
typedef int         (*fn_pcap_set_immediate_mode)(np_pcap_t *, int);
typedef int         (*fn_pcap_set_tstamp_precision)(np_pcap_t *, int);
typedef int         (*fn_pcap_activate)(np_pcap_t *);
typedef void        (*fn_pcap_close)(np_pcap_t *);
typedef int         (*fn_pcap_setfilter)(np_pcap_t *, struct np_bpf_program *);
typedef int         (*fn_pcap_next_ex)(np_pcap_t *, struct np_pkthdr **, const uint8_t **);
typedef int         (*fn_pcap_stats)(np_pcap_t *, struct np_stat *);
typedef int         (*fn_pcap_datalink)(np_pcap_t *);
typedef int         (*fn_pcap_list_datalinks)(np_pcap_t *, int **);
typedef void        (*fn_pcap_free_datalinks)(int *);
typedef int         (*fn_pcap_set_datalink)(np_pcap_t *, int);
typedef int         (*fn_pcap_setnonblock)(np_pcap_t *, int, char *);
typedef int         (*fn_pcap_getnonblock)(np_pcap_t *, char *);
typedef int         (*fn_pcap_inject)(np_pcap_t *, const void *, size_t);
typedef void        (*fn_pcap_breakloop)(np_pcap_t *);
typedef char       *(*fn_pcap_geterr)(np_pcap_t *);
typedef HANDLE      (*fn_pcap_getevent)(np_pcap_t *);

static struct {
    HMODULE dll;
    bool loaded;
    fn_pcap_findalldevs          findalldevs;
    fn_pcap_freealldevs          freealldevs;
    fn_pcap_create               create;
    fn_pcap_set_snaplen          set_snaplen;
    fn_pcap_set_promisc          set_promisc;
    fn_pcap_set_timeout          set_timeout;
    fn_pcap_set_buffer_size      set_buffer_size;
    fn_pcap_set_immediate_mode   set_immediate_mode;
    fn_pcap_set_tstamp_precision set_tstamp_precision;
    fn_pcap_activate             activate;
    fn_pcap_close                close;
    fn_pcap_setfilter            setfilter;
    fn_pcap_next_ex              next_ex;
    fn_pcap_stats                stats;
    fn_pcap_datalink             datalink;
    fn_pcap_list_datalinks       list_datalinks;
    fn_pcap_free_datalinks       free_datalinks;
    fn_pcap_set_datalink         set_datalink;
    fn_pcap_setnonblock          setnonblock;
    fn_pcap_getnonblock          getnonblock;
    fn_pcap_inject               inject;
    fn_pcap_breakloop            breakloop;
    fn_pcap_geterr               geterr;
    fn_pcap_getevent             getevent;
} g_np = {0};

static INIT_ONCE g_np_once = INIT_ONCE_STATIC_INIT;

#define VT_NPCAP_MAX 64
static SRWLOCK    g_np_lock = SRWLOCK_INIT;
static np_pcap_t *g_np_handles[VT_NPCAP_MAX];

static void copy_err(uint8_t *dst, size_t cap, const char *msg) {
    if (!dst || cap == 0) return;
    if (!msg) { dst[0] = 0; return; }
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1;
    memcpy(dst, msg, n);
    dst[n] = 0;
}

static BOOL CALLBACK npcap_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    wchar_t sysdir[MAX_PATH];
    UINT slen = GetSystemDirectoryW(sysdir, MAX_PATH);
    HMODULE h = NULL;
    if (slen > 0 && slen + 20 < MAX_PATH) {
        wchar_t path[MAX_PATH + 32];
        swprintf(path, sizeof(path) / sizeof(path[0]), L"%ls\\Npcap\\wpcap.dll", sysdir);
        h = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    if (!h) {
        h = LoadLibraryExW(L"wpcap.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    if (!h) return TRUE;

#define LOAD_SYM(field, name) g_np.field = (fn_##name)(void *)GetProcAddress(h, #name)
    LOAD_SYM(findalldevs,          pcap_findalldevs);
    LOAD_SYM(freealldevs,          pcap_freealldevs);
    LOAD_SYM(create,               pcap_create);
    LOAD_SYM(set_snaplen,          pcap_set_snaplen);
    LOAD_SYM(set_promisc,          pcap_set_promisc);
    LOAD_SYM(set_timeout,          pcap_set_timeout);
    LOAD_SYM(set_buffer_size,      pcap_set_buffer_size);
    LOAD_SYM(set_immediate_mode,   pcap_set_immediate_mode);
    LOAD_SYM(set_tstamp_precision, pcap_set_tstamp_precision);
    LOAD_SYM(activate,             pcap_activate);
    LOAD_SYM(close,                pcap_close);
    LOAD_SYM(setfilter,            pcap_setfilter);
    LOAD_SYM(next_ex,              pcap_next_ex);
    LOAD_SYM(stats,                pcap_stats);
    LOAD_SYM(datalink,             pcap_datalink);
    LOAD_SYM(list_datalinks,       pcap_list_datalinks);
    LOAD_SYM(free_datalinks,       pcap_free_datalinks);
    LOAD_SYM(set_datalink,         pcap_set_datalink);
    LOAD_SYM(setnonblock,          pcap_setnonblock);
    LOAD_SYM(getnonblock,          pcap_getnonblock);
    LOAD_SYM(inject,               pcap_inject);
    LOAD_SYM(breakloop,            pcap_breakloop);
    LOAD_SYM(geterr,               pcap_geterr);
    LOAD_SYM(getevent,             pcap_getevent);
#undef LOAD_SYM

    if (g_np.findalldevs && g_np.freealldevs && g_np.create && g_np.activate &&
        g_np.close && g_np.next_ex && g_np.datalink && g_np.stats) {
        g_np.dll = h;
        g_np.loaded = true;
    } else {
        FreeLibrary(h);
    }
    return TRUE;
}

static bool npcap_ready(void) {
    InitOnceExecuteOnce(&g_np_once, npcap_init_cb, NULL, NULL);
    return g_np.loaded;
}

static np_pcap_t *lookup_handle(int32_t handle) {
    if (handle <= 0 || handle > VT_NPCAP_MAX) return NULL;
    AcquireSRWLockShared(&g_np_lock);
    np_pcap_t *p = g_np_handles[handle - 1];
    ReleaseSRWLockShared(&g_np_lock);
    return p;
}

int32_t vt_npcap_available(void) {
    return npcap_ready() ? 1 : 0;
}

static void np_put_u32(uint8_t *out, size_t cap, size_t *pos, uint32_t v) {
    if (*pos + 4 <= cap) memcpy(out + *pos, &v, 4);
    *pos += 4;
}

static void np_put_bytes(uint8_t *out, size_t cap, size_t *pos, const uint8_t *p, size_t n) {
    np_put_u32(out, cap, pos, (uint32_t)n);
    if (n > 0 && p && *pos + n <= cap) memcpy(out + *pos, p, n);
    *pos += n;
}

static void np_put_sockaddr(uint8_t *out, size_t cap, size_t *pos, const struct sockaddr *sa) {
    if (!sa) { np_put_bytes(out, cap, pos, NULL, 0); return; }
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        uint8_t b[16] = {0};
        b[0] = 16; b[1] = 2;
        memcpy(b + 2, &a->sin_port, 2);
        memcpy(b + 4, &a->sin_addr, 4);
        np_put_bytes(out, cap, pos, b, 16);
        return;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        uint8_t b[28] = {0};
        b[0] = 28; b[1] = 30;
        memcpy(b + 2, &a->sin6_port, 2);
        memcpy(b + 4, &a->sin6_flowinfo, 4);
        memcpy(b + 8, &a->sin6_addr, 16);
        memcpy(b + 24, &a->sin6_scope_id, 4);
        np_put_bytes(out, cap, pos, b, 28);
        return;
    }
    np_put_bytes(out, cap, pos, NULL, 0);
}

int32_t vt_npcap_findalldevs(uint8_t *out, size_t cap, size_t *out_len, uint8_t *errbuf, size_t errcap) {
    if (out_len) *out_len = 0;
    if (!npcap_ready()) {
        copy_err(errbuf, errcap, "Npcap is not installed (wpcap.dll not found)");
        return 0; // Return empty list rather than hard error so offline/extcap still works.
    }
    char eb[256] = {0};
    struct np_pcap_if *all = NULL;
    if (g_np.findalldevs(&all, eb) != 0) {
        copy_err(errbuf, errcap, eb);
        return -1;
    }
    size_t pos = 0;
    for (struct np_pcap_if *d = all; d; d = d->next) {
        const char *name = d->name ? d->name : "";
        const char *desc = d->description ? d->description : "";
        np_put_bytes(out, cap, &pos, (const uint8_t *)name, strlen(name));
        np_put_bytes(out, cap, &pos, (const uint8_t *)desc, strlen(desc));
        np_put_u32(out, cap, &pos, d->flags);
        uint32_t acount = 0;
        for (struct np_pcap_addr *a = d->addresses; a; a = a->next) {
            if (a->addr && (a->addr->sa_family == AF_INET || a->addr->sa_family == AF_INET6)) acount++;
        }
        np_put_u32(out, cap, &pos, acount);
        for (struct np_pcap_addr *a = d->addresses; a; a = a->next) {
            if (!a->addr || (a->addr->sa_family != AF_INET && a->addr->sa_family != AF_INET6)) continue;
            np_put_sockaddr(out, cap, &pos, a->addr);
            np_put_sockaddr(out, cap, &pos, a->netmask);
            np_put_sockaddr(out, cap, &pos, a->broadaddr);
            np_put_sockaddr(out, cap, &pos, a->dstaddr);
        }
    }
    g_np.freealldevs(all);
    if (out_len) *out_len = pos;
    return (pos > cap) ? -34 : 0; // -ERANGE if caller needs larger buffer
}

int32_t vt_npcap_open(
    const uint8_t *dev, size_t dev_len,
    int32_t snaplen, int32_t promisc, int32_t timeout_ms,
    int32_t bufsize, int32_t immediate, int32_t nano,
    uint64_t *out_event, uint8_t *errbuf, size_t errcap)
{
    if (out_event) *out_event = 0;
    if (!npcap_ready()) {
        copy_err(errbuf, errcap, "Npcap is not installed (wpcap.dll not found)");
        return -1;
    }
    if (!dev || dev_len == 0) {
        copy_err(errbuf, errcap, "No capture device specified");
        return -5; // PCAP_ERROR_NO_SUCH_DEVICE
    }
    char dname[512];
    size_t n = dev_len >= sizeof(dname) ? sizeof(dname) - 1 : dev_len;
    memcpy(dname, dev, n);
    dname[n] = '\0';

    char eb[256] = {0};
    np_pcap_t *p = g_np.create(dname, eb);
    if (!p) {
        copy_err(errbuf, errcap, eb);
        return -1;
    }
    if (g_np.set_snaplen && snaplen > 0) g_np.set_snaplen(p, snaplen);
    if (g_np.set_promisc) g_np.set_promisc(p, promisc ? 1 : 0);
    if (g_np.set_timeout) g_np.set_timeout(p, timeout_ms > 0 ? timeout_ms : 100);
    if (g_np.set_buffer_size && bufsize > 0) g_np.set_buffer_size(p, bufsize);
    if (g_np.set_immediate_mode && immediate) g_np.set_immediate_mode(p, 1);
    if (g_np.set_tstamp_precision && nano) g_np.set_tstamp_precision(p, 1);

    int rc = g_np.activate(p);
    if (rc < 0) {
        copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_activate failed");
        g_np.close(p);
        return rc;
    }

    int32_t slot = -1;
    AcquireSRWLockExclusive(&g_np_lock);
    for (int i = 0; i < VT_NPCAP_MAX; ++i) {
        if (!g_np_handles[i]) {
            g_np_handles[i] = p;
            slot = i + 1;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_np_lock);
    if (slot < 0) {
        g_np.close(p);
        copy_err(errbuf, errcap, "Too many open Npcap capture handles");
        return -1;
    }
    if (out_event && g_np.getevent) {
        HANDLE ev = g_np.getevent(p);
        if (ev && ev != INVALID_HANDLE_VALUE) *out_event = (uint64_t)(uintptr_t)ev;
    }
    return slot;
}

int32_t vt_npcap_setfilter(int32_t handle, const uint8_t *insns_bytes, size_t insns_len, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p || !g_np.setfilter) { copy_err(errbuf, errcap, "Invalid Npcap handle"); return -1; }
    if (!insns_bytes || insns_len == 0 || (insns_len % sizeof(struct np_bpf_insn)) != 0) {
        copy_err(errbuf, errcap, "Invalid BPF filter instructions");
        return -1;
    }
    unsigned int count = (unsigned int)(insns_len / sizeof(struct np_bpf_insn));
    struct np_bpf_insn *copy = (struct np_bpf_insn *)malloc(insns_len);
    if (!copy) { copy_err(errbuf, errcap, "Out of memory"); return -1; }
    memcpy(copy, insns_bytes, insns_len);
    struct np_bpf_program prog;
    prog.bf_len = count;
    prog.bf_insns = copy;
    int rc = g_np.setfilter(p, &prog);
    if (rc < 0) copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_setfilter failed");
    free(copy);
    return rc;
}

int32_t vt_npcap_next_ex(
    int32_t handle,
    int64_t *out_sec, int32_t *out_usec, uint32_t *out_caplen, uint32_t *out_len,
    uint8_t *pkt_buf, size_t pkt_cap, uint8_t *errbuf, size_t errcap)
{
    np_pcap_t *p = lookup_handle(handle);
    if (!p) { copy_err(errbuf, errcap, "Invalid Npcap handle"); return -1; }
    struct np_pkthdr *hdr = NULL;
    const uint8_t *data = NULL;
    int rc = g_np.next_ex(p, &hdr, &data);
    if (rc == 1 && hdr && data) {
        if (out_sec) *out_sec = (int64_t)hdr->ts.tv_sec;
        if (out_usec) *out_usec = (int32_t)hdr->ts.tv_usec;
        uint32_t copy_n = hdr->caplen;
        if ((size_t)copy_n > pkt_cap) copy_n = (uint32_t)pkt_cap;
        if (pkt_buf && copy_n > 0) memcpy(pkt_buf, data, copy_n);
        if (out_caplen) *out_caplen = copy_n;
        if (out_len) *out_len = hdr->len;
        return 1;
    }
    if (rc == -1) copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_next_ex failed");
    return rc;
}

int32_t vt_npcap_stats(int32_t handle, uint32_t *out_recv, uint32_t *out_drop, uint32_t *out_ifdrop, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p) { copy_err(errbuf, errcap, "Invalid Npcap handle"); return -1; }
    struct np_stat st;
    memset(&st, 0, sizeof(st));
    int rc = g_np.stats(p, &st);
    if (rc < 0) {
        copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_stats failed");
        return -1;
    }
    if (out_recv) *out_recv = st.ps_recv;
    if (out_drop) *out_drop = st.ps_drop;
    if (out_ifdrop) *out_ifdrop = st.ps_ifdrop;
    return 0;
}

int32_t vt_npcap_datalink(int32_t handle) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p) return -1;
    return g_np.datalink(p);
}

int32_t vt_npcap_list_datalinks(int32_t handle, int32_t *out_dlts, size_t max_dlts) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p) return -1;
    if (!g_np.list_datalinks || !g_np.free_datalinks) {
        if (out_dlts && max_dlts >= 1) { out_dlts[0] = g_np.datalink(p); return 1; }
        return 0;
    }
    int *list = NULL;
    int n = g_np.list_datalinks(p, &list);
    if (n < 0 || !list) return n;
    int k = (size_t)n > max_dlts ? (int)max_dlts : n;
    for (int i = 0; i < k; ++i) out_dlts[i] = list[i];
    g_np.free_datalinks(list);
    return k;
}

int32_t vt_npcap_set_datalink(int32_t handle, int32_t dlt, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p || !g_np.set_datalink) { copy_err(errbuf, errcap, "Cannot set datalink"); return -1; }
    int rc = g_np.set_datalink(p, dlt);
    if (rc < 0) copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_set_datalink failed");
    return rc;
}

int32_t vt_npcap_setnonblock(int32_t handle, int32_t nonblock, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p || !g_np.setnonblock) { copy_err(errbuf, errcap, "Invalid Npcap handle"); return -1; }
    char eb[256] = {0};
    int rc = g_np.setnonblock(p, nonblock ? 1 : 0, eb);
    if (rc < 0) copy_err(errbuf, errcap, eb);
    return rc;
}

int32_t vt_npcap_getnonblock(int32_t handle, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p || !g_np.getnonblock) { copy_err(errbuf, errcap, "Invalid Npcap handle"); return -1; }
    char eb[256] = {0};
    int rc = g_np.getnonblock(p, eb);
    if (rc < 0) copy_err(errbuf, errcap, eb);
    return rc;
}

int32_t vt_npcap_inject(int32_t handle, const uint8_t *buf, size_t len, uint8_t *errbuf, size_t errcap) {
    np_pcap_t *p = lookup_handle(handle);
    if (!p || !g_np.inject) { copy_err(errbuf, errcap, "Packet injection not supported"); return -1; }
    int rc = g_np.inject(p, buf, len);
    if (rc < 0) copy_err(errbuf, errcap, g_np.geterr ? g_np.geterr(p) : "pcap_inject failed");
    return rc;
}

void vt_npcap_breakloop(int32_t handle) {
    np_pcap_t *p = lookup_handle(handle);
    if (p && g_np.breakloop) g_np.breakloop(p);
}

void vt_npcap_close(int32_t handle) {
    if (handle <= 0 || handle > VT_NPCAP_MAX) return;
    AcquireSRWLockExclusive(&g_np_lock);
    np_pcap_t *p = g_np_handles[handle - 1];
    g_np_handles[handle - 1] = NULL;
    ReleaseSRWLockExclusive(&g_np_lock);
    if (p && g_np.close) g_np.close(p);
}

#endif // _WIN32

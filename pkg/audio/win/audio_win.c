// SPDX-License-Identifier: GPL-2.0-or-later
//
// Windows WASAPI shared-mode audio output backend for `pkg/audio` (pure C23 Win32/COM).
// Owns all WASAPI COM objects on a dedicated MTA render thread (`COINIT_MULTITHREADED`)
// so callers on STA UI threads never violate COM apartment rules. Uses the same lock-free
// SPSC ring as macOS/Linux via Win32 Interlocked operations.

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
#include <objbase.h>
#include <mmreg.h>
#include <propidl.h>
#include <propsys.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <avrt.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "../audio_abi.h"

#ifndef AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
#define AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM 0x80000000u
#endif
#ifndef AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
#define AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY 0x08000000u
#endif

// Local GUID/PROPERTYKEY definitions avoid requiring `uuid.lib` at link time.
static const GUID BLOOD_CLSID_MMDeviceEnumerator = {
    0xBCDE0395u, 0xE52Fu, 0x467Cu, { 0x8Eu, 0x3Du, 0xC4u, 0x57u, 0x92u, 0x91u, 0x69u, 0x2Eu }
};
static const GUID BLOOD_IID_IMMDeviceEnumerator = {
    0xA95664D2u, 0x9614u, 0x4F35u, { 0xA7u, 0x46u, 0xDEu, 0x8Du, 0xB6u, 0x36u, 0x17u, 0xE6u }
};
static const GUID BLOOD_IID_IAudioClient = {
    0x1CB9AD4Cu, 0xDBFAu, 0x4C32u, { 0xB1u, 0x78u, 0xC2u, 0xF5u, 0x68u, 0xA7u, 0x03u, 0xB2u }
};
static const GUID BLOOD_IID_IAudioRenderClient = {
    0xF294ACFCu, 0x3146u, 0x4483u, { 0xA7u, 0xBFu, 0xADu, 0xDCu, 0xA7u, 0xC2u, 0x60u, 0xE2u }
};
static const PROPERTYKEY BLOOD_PKEY_Device_FriendlyName = {
    { 0xA45C254Eu, 0xDF1Cu, 0x4EFDu, { 0x80u, 0x20u, 0x67u, 0xD1u, 0x46u, 0xA8u, 0x50u, 0xE0u } },
    14u
};

// ---- Lock-free atomic helpers (Win32 Interlocked) ----

static inline uint64_t win_load_u64(volatile LONG64 *p) {
    return (uint64_t)InterlockedCompareExchange64(p, 0, 0);
}

static inline void win_store_u64(volatile LONG64 *p, uint64_t v) {
    (void)InterlockedExchange64(p, (LONG64)v);
}

static inline LONG win_load_i32(volatile LONG *p) {
    return InterlockedCompareExchange(p, 0, 0);
}

static inline void win_store_i32(volatile LONG *p, LONG v) {
    (void)InterlockedExchange(p, v);
}

// ---- Module state ----

static SRWLOCK g_ctrl_lock = SRWLOCK_INIT;

static int16_t         g_ring[BLOOD_AUDIO_RING_SAMPLES];
static volatile LONG64 g_put;
static volatile LONG64 g_taken;
static volatile LONG   g_channels;
static volatile LONG   g_running;
static volatile LONG   g_stop;

static bool     g_open;
static HANDLE   g_thread;
static HANDLE   g_ready_event;
static HANDLE   g_stop_event;
static HANDLE   g_wake_event;
static uint32_t g_open_rate;
static uint32_t g_open_channels;
static wchar_t *g_open_name;
static int32_t  g_open_result;

static wchar_t *utf8_to_wide_copy(const uint8_t *src, size_t len) {
    if (!src || len == 0 || len > 65536u || memchr(src, 0, len) != NULL) return NULL;
    int wlen = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, NULL, 0);
    if (wlen <= 0) return NULL;
    wchar_t *buf = (wchar_t *)malloc(((size_t)wlen + 1u) * sizeof(wchar_t));
    if (!buf) return NULL;
    int got = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, buf, wlen);
    if (got != wlen) {
        free(buf);
        return NULL;
    }
    buf[wlen] = L'\0';
    return buf;
}

static bool device_friendly_name_wide(IMMDevice *dev, wchar_t **out_wide) {
    *out_wide = NULL;
    IPropertyStore *store = NULL;
    if (FAILED(IMMDevice_OpenPropertyStore(dev, STGM_READ, &store)) || !store) return false;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    bool ok = false;
    if (SUCCEEDED(IPropertyStore_GetValue(store, &BLOOD_PKEY_Device_FriendlyName, &pv))) {
        if (pv.vt == VT_LPWSTR && pv.pwszVal != NULL && pv.pwszVal[0] != L'\0') {
            size_t n = wcslen(pv.pwszVal);
            wchar_t *copy = (wchar_t *)malloc((n + 1u) * sizeof(wchar_t));
            if (copy) {
                memcpy(copy, pv.pwszVal, (n + 1u) * sizeof(wchar_t));
                *out_wide = copy;
                ok = true;
            }
        }
        (void)PropVariantClear(&pv);
    }
    IPropertyStore_Release(store);
    return ok;
}

static void append_device_name_utf8(IMMDevice *dev, uint8_t *to, size_t room, size_t *used) {
    wchar_t *wname = NULL;
    if (!device_friendly_name_wide(dev, &wname) || !wname) return;
    int wlen = (int)wcslen(wname);
    if (wlen > 0) {
        int ulen = WideCharToMultiByte(CP_UTF8, 0, wname, wlen, NULL, 0, NULL, NULL);
        if (ulen > 0 && (size_t)ulen + 1u <= room - *used) {
            int wrote = WideCharToMultiByte(CP_UTF8, 0, wname, wlen, (char *)(to + *used), ulen, NULL, NULL);
            if (wrote == ulen) {
                for (int i = 0; i < ulen; i++) {
                    uint8_t c = to[*used + (size_t)i];
                    if (c == '\n' || c == '\r') to[*used + (size_t)i] = ' ';
                }
                to[*used + (size_t)ulen] = '\n';
                *used += (size_t)ulen + 1u;
            }
        }
    }
    free(wname);
}

static IMMDevice *find_render_device(IMMDeviceEnumerator *enumerator, const wchar_t *wanted_name) {
    IMMDevice *chosen = NULL;
    if (wanted_name && wanted_name[0] != L'\0') {
        IMMDeviceCollection *coll = NULL;
        if (SUCCEEDED(IMMDeviceEnumerator_EnumAudioEndpoints(enumerator, eRender, DEVICE_STATE_ACTIVE, &coll)) && coll) {
            UINT count = 0;
            if (SUCCEEDED(IMMDeviceCollection_GetCount(coll, &count))) {
                for (UINT i = 0; i < count; i++) {
                    IMMDevice *dev = NULL;
                    if (FAILED(IMMDeviceCollection_Item(coll, i, &dev)) || !dev) continue;
                    wchar_t *wname = NULL;
                    bool matched = device_friendly_name_wide(dev, &wname) && wname && wcscmp(wname, wanted_name) == 0;
                    free(wname);
                    if (matched) {
                        chosen = dev;
                        break;
                    }
                    IMMDevice_Release(dev);
                }
            }
            IMMDeviceCollection_Release(coll);
        }
    }
    if (!chosen) {
        (void)IMMDeviceEnumerator_GetDefaultAudioEndpoint(enumerator, eRender, eConsole, &chosen);
    }
    return chosen;
}

static void fill_wasapi_buffer(
    IAudioClient *client,
    IAudioRenderClient *render,
    UINT32 buf_frames,
    uint32_t chans
) {
    UINT32 padding = 0;
    if (FAILED(IAudioClient_GetCurrentPadding(client, &padding))) return;
    if (padding >= buf_frames) return;
    UINT32 frames = buf_frames - padding;
    BYTE *raw = NULL;
    if (FAILED(IAudioRenderClient_GetBuffer(render, frames, &raw)) || !raw) return;

    int16_t *out = (int16_t *)raw;
    size_t want = (size_t)frames * (size_t)chans;
    uint64_t from = win_load_u64(&g_taken);
    uint64_t to   = win_load_u64(&g_put);
    uint64_t avail = to - from;
    size_t have = avail < want ? (size_t)avail : want;
    for (size_t i = 0; i < have; i++) {
        out[i] = g_ring[(from + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)];
    }
    if (have < want) {
        memset(out + have, 0, (want - have) * sizeof(int16_t));
    }
    win_store_u64(&g_taken, from + have);
    (void)IAudioRenderClient_ReleaseBuffer(render, frames, 0);
}

static DWORD WINAPI audio_win_thread(LPVOID param) {
    (void)param;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool need_uninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        g_open_result = -1;
        (void)SetEvent(g_ready_event);
        return 0;
    }

    IMMDeviceEnumerator *enumerator = NULL;
    IMMDevice           *device     = NULL;
    IAudioClient        *client     = NULL;
    IAudioRenderClient  *render     = NULL;
    HANDLE               audio_evt  = NULL;
    HANDLE               avrt       = NULL;
    UINT32               buf_frames = 0;
    bool                 started    = false;

    const uint32_t rate  = g_open_rate;
    const uint32_t chans = g_open_channels;

    hr = CoCreateInstance(
        &BLOOD_CLSID_MMDeviceEnumerator,
        NULL,
        CLSCTX_ALL,
        &BLOOD_IID_IMMDeviceEnumerator,
        (void **)&enumerator
    );
    if (FAILED(hr) || !enumerator) goto fail_init;

    device = find_render_device(enumerator, g_open_name);
    if (!device) goto fail_init;

    hr = IMMDevice_Activate(device, &BLOOD_IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client);
    if (FAILED(hr) || !client) goto fail_init;

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag      = WAVE_FORMAT_PCM;
    wfx.nChannels       = (WORD)chans;
    wfx.nSamplesPerSec  = rate;
    wfx.wBitsPerSample  = 16u;
    wfx.nBlockAlign     = (WORD)(chans * 2u);
    wfx.nAvgBytesPerSec = rate * chans * 2u;
    wfx.cbSize          = 0u;

    const REFERENCE_TIME buf_duration = 1000000; // 100 ms (100-ns units)
    DWORD flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
                  AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
                  AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
    hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED, flags, buf_duration, 0, &wfx, NULL);
    if (FAILED(hr)) {
        flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM;
        hr = IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED, flags, buf_duration, 0, &wfx, NULL);
    }
    if (FAILED(hr)) goto fail_init;

    audio_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!audio_evt) goto fail_init;
    hr = IAudioClient_SetEventHandle(client, audio_evt);
    if (FAILED(hr)) goto fail_init;

    hr = IAudioClient_GetBufferSize(client, &buf_frames);
    if (FAILED(hr) || buf_frames == 0) goto fail_init;

    hr = IAudioClient_GetService(client, &BLOOD_IID_IAudioRenderClient, (void **)&render);
    if (FAILED(hr) || !render) goto fail_init;

    win_store_i32(&g_channels, (LONG)chans);
    g_open_result = 0;
    (void)SetEvent(g_ready_event);

    DWORD task_idx = 0;
    avrt = AvSetMmThreadCharacteristicsW(L"Pro Audio", &task_idx);

    while (win_load_i32(&g_stop) == 0) {
        bool want_run = win_load_i32(&g_running) != 0;
        if (want_run && !started) {
            fill_wasapi_buffer(client, render, buf_frames, chans);
            if (SUCCEEDED(IAudioClient_Start(client))) {
                started = true;
            }
        } else if (!want_run && started) {
            (void)IAudioClient_Stop(client);
            started = false;
        }

        if (started) {
            HANDLE waits[3] = { g_stop_event, g_wake_event, audio_evt };
            (void)WaitForMultipleObjects(3u, waits, FALSE, 20u);
            if (win_load_i32(&g_stop) == 0 && win_load_i32(&g_running) != 0) {
                fill_wasapi_buffer(client, render, buf_frames, chans);
            }
        } else {
            HANDLE waits[2] = { g_stop_event, g_wake_event };
            (void)WaitForMultipleObjects(2u, waits, FALSE, 50u);
        }
    }

    if (started) {
        (void)IAudioClient_Stop(client);
    }
    if (avrt) {
        (void)AvRevertMmThreadCharacteristics(avrt);
    }
    goto cleanup;

fail_init:
    g_open_result = -1;
    (void)SetEvent(g_ready_event);

cleanup:
    if (render) IAudioRenderClient_Release(render);
    if (client) IAudioClient_Release(client);
    if (device) IMMDevice_Release(device);
    if (enumerator) IMMDeviceEnumerator_Release(enumerator);
    if (audio_evt) CloseHandle(audio_evt);
    if (need_uninit) CoUninitialize();
    return 0;
}

static void close_locked(void) {
    if (g_thread) {
        win_store_i32(&g_running, 0);
        win_store_i32(&g_stop, 1);
        if (g_stop_event) (void)SetEvent(g_stop_event);
        (void)WaitForSingleObject(g_thread, INFINITE);
        CloseHandle(g_thread);
        g_thread = NULL;
    }
    if (g_ready_event) { CloseHandle(g_ready_event); g_ready_event = NULL; }
    if (g_stop_event)  { CloseHandle(g_stop_event);  g_stop_event  = NULL; }
    if (g_wake_event)  { CloseHandle(g_wake_event);  g_wake_event  = NULL; }
    free(g_open_name);
    g_open_name = NULL;
    g_open = false;
    g_open_rate = 0;
    g_open_channels = 0;
    win_store_i32(&g_channels, 0);
    win_store_u64(&g_put, 0);
    win_store_u64(&g_taken, 0);
    win_store_i32(&g_running, 0);
    win_store_i32(&g_stop, 0);
}

uint64_t blood_audio_outputs(uint8_t *to, size_t room) {
    if (!to || room == 0) return 0;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool need_uninit = SUCCEEDED(hr);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return 0;

    size_t used = 0;
    IMMDeviceEnumerator *enumerator = NULL;
    IMMDevice           *def_dev    = NULL;
    LPWSTR               def_id     = NULL;
    IMMDeviceCollection *coll       = NULL;

    hr = CoCreateInstance(
        &BLOOD_CLSID_MMDeviceEnumerator,
        NULL,
        CLSCTX_ALL,
        &BLOOD_IID_IMMDeviceEnumerator,
        (void **)&enumerator
    );
    if (FAILED(hr) || !enumerator) goto done;

    if (SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(enumerator, eRender, eConsole, &def_dev)) && def_dev) {
        append_device_name_utf8(def_dev, to, room, &used);
        (void)IMMDevice_GetId(def_dev, &def_id);
        IMMDevice_Release(def_dev);
        def_dev = NULL;
    }

    if (SUCCEEDED(IMMDeviceEnumerator_EnumAudioEndpoints(enumerator, eRender, DEVICE_STATE_ACTIVE, &coll)) && coll) {
        UINT count = 0;
        if (SUCCEEDED(IMMDeviceCollection_GetCount(coll, &count))) {
            for (UINT i = 0; i < count; i++) {
                IMMDevice *dev = NULL;
                if (FAILED(IMMDeviceCollection_Item(coll, i, &dev)) || !dev) continue;
                bool is_def = false;
                if (def_id) {
                    LPWSTR id = NULL;
                    if (SUCCEEDED(IMMDevice_GetId(dev, &id)) && id) {
                        is_def = (wcscmp(id, def_id) == 0);
                        CoTaskMemFree(id);
                    }
                }
                if (!is_def) {
                    append_device_name_utf8(dev, to, room, &used);
                }
                IMMDevice_Release(dev);
            }
        }
        IMMDeviceCollection_Release(coll);
    }

done:
    if (def_id) CoTaskMemFree(def_id);
    if (enumerator) IMMDeviceEnumerator_Release(enumerator);
    if (need_uninit) CoUninitialize();
    return (uint64_t)used;
}

int32_t blood_audio_open(const uint8_t *name, size_t len, uint32_t rate, uint32_t chans) {
    AcquireSRWLockExclusive(&g_ctrl_lock);
    close_locked();

    if (rate < BLOOD_AUDIO_MIN_RATE || rate > BLOOD_AUDIO_MAX_RATE ||
        chans < BLOOD_AUDIO_MIN_CHANNELS || chans > BLOOD_AUDIO_MAX_CHANNELS) {
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return -1;
    }
    if (len > 0 && !name) {
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return -1;
    }

    if (len > 0) {
        g_open_name = utf8_to_wide_copy(name, len);
    }
    g_open_rate = rate;
    g_open_channels = chans;
    g_open_result = -1;
    win_store_u64(&g_put, 0);
    win_store_u64(&g_taken, 0);
    win_store_i32(&g_running, 0);
    win_store_i32(&g_stop, 0);
    win_store_i32(&g_channels, 0);

    g_ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_stop_event  = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wake_event  = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!g_ready_event || !g_stop_event || !g_wake_event) {
        close_locked();
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return -1;
    }

    g_thread = CreateThread(NULL, 0, audio_win_thread, NULL, 0, NULL);
    if (!g_thread) {
        close_locked();
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return -1;
    }

    (void)WaitForSingleObject(g_ready_event, INFINITE);
    int32_t rc = g_open_result;
    if (rc != 0) {
        close_locked();
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return rc;
    }

    g_open = true;
    ReleaseSRWLockExclusive(&g_ctrl_lock);
    return 0;
}

uint64_t blood_audio_put(const int16_t *from, size_t count) {
    LONG chans_i = win_load_i32(&g_channels);
    if (chans_i <= 0 || !from || count == 0) return 0;
    uint32_t chans = (uint32_t)chans_i;
    uint64_t at   = win_load_u64(&g_put);
    uint64_t cons = win_load_u64(&g_taken);
    uint64_t used = at - cons;
    size_t room = used < BLOOD_AUDIO_RING_SAMPLES ? (size_t)(BLOOD_AUDIO_RING_SAMPLES - used) : 0;
    if (count > room) count = room;
    count -= count % chans;
    for (size_t i = 0; i < count; i++) {
        g_ring[(at + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)] = from[i];
    }
    win_store_u64(&g_put, at + count);
    return (uint64_t)count;
}

int32_t blood_audio_run(uint32_t on) {
    AcquireSRWLockExclusive(&g_ctrl_lock);
    if (!g_open) {
        ReleaseSRWLockExclusive(&g_ctrl_lock);
        return -1;
    }
    win_store_i32(&g_running, on ? 1 : 0);
    if (g_wake_event) (void)SetEvent(g_wake_event);
    ReleaseSRWLockExclusive(&g_ctrl_lock);
    return 0;
}

uint64_t blood_audio_done(void) {
    LONG chans_i = win_load_i32(&g_channels);
    return chans_i > 0 ? win_load_u64(&g_taken) / (uint64_t)(uint32_t)chans_i : 0;
}

void blood_audio_close(void) {
    AcquireSRWLockExclusive(&g_ctrl_lock);
    close_locked();
    ReleaseSRWLockExclusive(&g_ctrl_lock);
}

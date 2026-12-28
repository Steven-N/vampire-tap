/* SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Linux audio output backend for `pkg/audio` (pure C11, zero build-time -dev deps).
 * Runtime-dlopens `libpulse-simple.so.0` (works on PipeWire via pipewire-pulse and PulseAudio),
 * falls back to `libasound.so.2` (ALSA PCM), and degrades cleanly to headless silence
 * (0 outputs, `open` returns -1) when neither runtime library or audio device is present.
 */
#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../audio_abi.h"

enum {
    CHUNK_SHORTEST = 256,
    CHUNK_LONGEST  = 4096,
    CHUNK_MAX_SAMP = CHUNK_LONGEST * BLOOD_AUDIO_MAX_CHANNELS,
};

/* ---- Stable PulseAudio `libpulse-simple.so.0` ABI ---- */

typedef enum {
    BLOOD_PA_STREAM_PLAYBACK = 1
} blood_pa_stream_direction_t;

typedef enum {
    BLOOD_PA_SAMPLE_S16LE = 3,
    BLOOD_PA_SAMPLE_S16BE = 4
} blood_pa_sample_format_t;

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define BLOOD_PA_SAMPLE_S16NE BLOOD_PA_SAMPLE_S16BE
#else
#define BLOOD_PA_SAMPLE_S16NE BLOOD_PA_SAMPLE_S16LE
#endif

typedef struct {
    blood_pa_sample_format_t format;
    uint32_t                 rate;
    uint8_t                  channels;
} blood_pa_sample_spec;

typedef struct {
    uint32_t maxlength;
    uint32_t tlength;
    uint32_t prebuf;
    uint32_t minreq;
    uint32_t fragsize;
} blood_pa_buffer_attr;

typedef struct pa_simple blood_pa_simple;

typedef blood_pa_simple *(*pa_simple_new_fn)(
    const char *server,
    const char *name,
    blood_pa_stream_direction_t dir,
    const char *dev,
    const char *stream_name,
    const blood_pa_sample_spec *ss,
    const void *map,
    const blood_pa_buffer_attr *attr,
    int *error
);
typedef void (*pa_simple_free_fn)(blood_pa_simple *s);
typedef int  (*pa_simple_write_fn)(blood_pa_simple *s, const void *data, size_t bytes, int *error);
typedef int  (*pa_simple_flush_fn)(blood_pa_simple *s, int *error);

typedef struct {
    bool               probed;
    bool               available;
    void              *handle;
    pa_simple_new_fn   simple_new;
    pa_simple_free_fn  simple_free;
    pa_simple_write_fn simple_write;
    pa_simple_flush_fn simple_flush;
} pulse_api_t;

/* ---- Stable ALSA `libasound.so.2` ABI ---- */

typedef struct _snd_pcm blood_snd_pcm_t;
typedef unsigned long   blood_snd_pcm_uframes_t;
typedef long            blood_snd_pcm_sframes_t;

typedef enum {
    BLOOD_SND_PCM_STREAM_PLAYBACK = 0
} blood_snd_pcm_stream_t;

typedef enum {
    BLOOD_SND_PCM_FORMAT_S16_LE = 2,
    BLOOD_SND_PCM_FORMAT_S16_BE = 3
} blood_snd_pcm_format_t;

#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define BLOOD_ALSA_FORMAT_S16 BLOOD_SND_PCM_FORMAT_S16_BE
#else
#define BLOOD_ALSA_FORMAT_S16 BLOOD_SND_PCM_FORMAT_S16_LE
#endif

typedef enum {
    BLOOD_SND_PCM_ACCESS_RW_INTERLEAVED = 3
} blood_snd_pcm_access_t;

typedef void (*snd_lib_error_handler_t)(const char *file, int line, const char *function, int err, const char *fmt, ...);
typedef int  (*snd_lib_error_set_handler_fn)(snd_lib_error_handler_t handler);
typedef int  (*snd_pcm_open_fn)(blood_snd_pcm_t **pcm, const char *name, blood_snd_pcm_stream_t stream, int mode);
typedef int  (*snd_pcm_close_fn)(blood_snd_pcm_t *pcm);
typedef int  (*snd_pcm_set_params_fn)(
    blood_snd_pcm_t *pcm,
    blood_snd_pcm_format_t format,
    blood_snd_pcm_access_t access,
    unsigned int channels,
    unsigned int rate,
    int soft_resample,
    unsigned int latency
);
typedef blood_snd_pcm_sframes_t (*snd_pcm_writei_fn)(blood_snd_pcm_t *pcm, const void *buffer, blood_snd_pcm_uframes_t size);
typedef int (*snd_pcm_prepare_fn)(blood_snd_pcm_t *pcm);
typedef int (*snd_pcm_drop_fn)(blood_snd_pcm_t *pcm);

typedef struct {
    bool                 probed;
    bool                 available;
    void                *handle;
    snd_pcm_open_fn      pcm_open;
    snd_pcm_close_fn     pcm_close;
    snd_pcm_set_params_fn pcm_set_params;
    snd_pcm_writei_fn    pcm_writei;
    snd_pcm_prepare_fn   pcm_prepare;
    snd_pcm_drop_fn      pcm_drop;
} alsa_api_t;

typedef enum {
    BACKEND_NONE  = 0,
    BACKEND_PULSE = 1,
    BACKEND_ALSA  = 2
} audio_backend_t;

/* ---- Module state ---- */

static pthread_mutex_t g_ctrl_mu = PTHREAD_MUTEX_INITIALIZER;
static pulse_api_t     g_pulse;
static alsa_api_t      g_alsa;

static int16_t          g_ring[BLOOD_AUDIO_RING_SAMPLES];
static int16_t          g_chunk[CHUNK_MAX_SAMP];
static _Atomic uint64_t g_put;
static _Atomic uint64_t g_taken;
static _Atomic uint32_t g_channels;
static _Atomic int      g_running;
static _Atomic int      g_stop;
static _Atomic int      g_flush_req;

static bool             g_open;
static audio_backend_t  g_backend;
static blood_pa_simple *g_pa_handle;
static blood_snd_pcm_t *g_alsa_handle;
static uint32_t         g_rate;
static uint32_t         g_chunk_frames;
static pthread_t        g_thread;

static void quiet_alsa_error_handler(const char *file, int line, const char *function, int err, const char *fmt, ...) {
    (void)file;
    (void)line;
    (void)function;
    (void)err;
    (void)fmt;
}

static bool load_sym(void *handle, const char *name, void *dst_fn_ptr, size_t fn_size) {
    void *sym = dlsym(handle, name);
    if (!sym) return false;
    memcpy(dst_fn_ptr, &sym, fn_size);
    return true;
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static bool ensure_pulse_loaded(void) {
    if (g_pulse.probed) return g_pulse.available;
    g_pulse.probed = true;
    void *h = dlopen("libpulse-simple.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return false;

    bool ok = load_sym(h, "pa_simple_new", &g_pulse.simple_new, sizeof g_pulse.simple_new) &&
              load_sym(h, "pa_simple_free", &g_pulse.simple_free, sizeof g_pulse.simple_free) &&
              load_sym(h, "pa_simple_write", &g_pulse.simple_write, sizeof g_pulse.simple_write);
    (void)load_sym(h, "pa_simple_flush", &g_pulse.simple_flush, sizeof g_pulse.simple_flush);

    if (!ok) {
        dlclose(h);
        memset(&g_pulse, 0, sizeof g_pulse);
        g_pulse.probed = true;
        return false;
    }
    g_pulse.handle = h;
    g_pulse.available = true;
    return true;
}

static bool ensure_alsa_loaded(void) {
    if (g_alsa.probed) return g_alsa.available;
    g_alsa.probed = true;
    void *h = dlopen("libasound.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return false;

    bool ok = load_sym(h, "snd_pcm_open", &g_alsa.pcm_open, sizeof g_alsa.pcm_open) &&
              load_sym(h, "snd_pcm_close", &g_alsa.pcm_close, sizeof g_alsa.pcm_close) &&
              load_sym(h, "snd_pcm_set_params", &g_alsa.pcm_set_params, sizeof g_alsa.pcm_set_params) &&
              load_sym(h, "snd_pcm_writei", &g_alsa.pcm_writei, sizeof g_alsa.pcm_writei) &&
              load_sym(h, "snd_pcm_prepare", &g_alsa.pcm_prepare, sizeof g_alsa.pcm_prepare);
    (void)load_sym(h, "snd_pcm_drop", &g_alsa.pcm_drop, sizeof g_alsa.pcm_drop);

    if (!ok) {
        dlclose(h);
        memset(&g_alsa, 0, sizeof g_alsa);
        g_alsa.probed = true;
        return false;
    }

    snd_lib_error_set_handler_fn set_err = NULL;
    if (load_sym(h, "snd_lib_error_set_handler", &set_err, sizeof set_err) && set_err) {
        (void)set_err(quiet_alsa_error_handler);
    }

    g_alsa.handle = h;
    g_alsa.available = true;
    return true;
}

static blood_pa_simple *pulse_open_stream(const char *dev, uint32_t rate, uint32_t chans) {
    if (!ensure_pulse_loaded()) return NULL;
    blood_pa_sample_spec ss;
    ss.format = BLOOD_PA_SAMPLE_S16NE;
    ss.rate = rate;
    ss.channels = (uint8_t)chans;

    uint32_t target_frames = rate / 20u; /* ~50 ms server target latency */
    if (target_frames < 512u) target_frames = 512u;
    if (target_frames > 8192u) target_frames = 8192u;

    blood_pa_buffer_attr attr;
    attr.maxlength = (uint32_t)-1;
    attr.tlength   = target_frames * chans * (uint32_t)sizeof(int16_t);
    attr.prebuf    = (uint32_t)-1;
    attr.minreq    = (uint32_t)-1;
    attr.fragsize  = (uint32_t)-1;

    int err = 0;
    blood_pa_simple *s = g_pulse.simple_new(
        NULL, "blood-audio", BLOOD_PA_STREAM_PLAYBACK, dev, "playback", &ss, NULL, &attr, &err
    );
    if (!s && dev != NULL) {
        s = g_pulse.simple_new(
            NULL, "blood-audio", BLOOD_PA_STREAM_PLAYBACK, NULL, "playback", &ss, NULL, &attr, &err
        );
    }
    return s;
}

static blood_snd_pcm_t *alsa_open_stream(const char *dev, uint32_t rate, uint32_t chans) {
    if (!ensure_alsa_loaded()) return NULL;
    blood_snd_pcm_t *pcm = NULL;
    const char *target = (dev && dev[0] != '\0') ? dev : "default";
    int rc = g_alsa.pcm_open(&pcm, target, BLOOD_SND_PCM_STREAM_PLAYBACK, 0);
    if (rc < 0 && dev != NULL && strcmp(target, "default") != 0) {
        pcm = NULL;
        rc = g_alsa.pcm_open(&pcm, "default", BLOOD_SND_PCM_STREAM_PLAYBACK, 0);
    }
    if (rc < 0 || !pcm) return NULL;
    rc = g_alsa.pcm_set_params(
        pcm,
        BLOOD_ALSA_FORMAT_S16,
        BLOOD_SND_PCM_ACCESS_RW_INTERLEAVED,
        chans,
        rate,
        1,       /* allow ALSA software resampling */
        50000u   /* 50 ms target latency */
    );
    if (rc < 0) {
        (void)g_alsa.pcm_close(pcm);
        return NULL;
    }
    return pcm;
}

static bool probe_any_output_locked(void) {
    if (g_open) return true;
    blood_pa_simple *pa = pulse_open_stream(NULL, 44100u, 2u);
    if (pa) {
        g_pulse.simple_free(pa);
        return true;
    }
    blood_snd_pcm_t *pcm = alsa_open_stream(NULL, 44100u, 2u);
    if (pcm) {
        (void)g_alsa.pcm_close(pcm);
        return true;
    }
    return false;
}

static void render_flush_backend(void) {
    if (g_backend == BACKEND_PULSE && g_pa_handle && g_pulse.simple_flush) {
        int err = 0;
        (void)g_pulse.simple_flush(g_pa_handle, &err);
    } else if (g_backend == BACKEND_ALSA && g_alsa_handle) {
        if (g_alsa.pcm_drop) (void)g_alsa.pcm_drop(g_alsa_handle);
        (void)g_alsa.pcm_prepare(g_alsa_handle);
    }
}

static bool write_alsa_chunk(const int16_t *buf, uint32_t frames, uint32_t chans) {
    uint32_t offset = 0;
    int retries = 0;
    while (offset < frames && !atomic_load_explicit(&g_stop, memory_order_acquire)) {
        blood_snd_pcm_sframes_t w = g_alsa.pcm_writei(
            g_alsa_handle,
            buf + (size_t)offset * (size_t)chans,
            (blood_snd_pcm_uframes_t)(frames - offset)
        );
        if (w > 0) {
            offset += (uint32_t)w;
            retries = 0;
        } else if (w == -EPIPE) {
            if (++retries > 2 || g_alsa.pcm_prepare(g_alsa_handle) < 0) return false;
        } else if (w == -EINTR) {
            if (++retries > 4) return false;
            continue;
        } else {
            (void)g_alsa.pcm_prepare(g_alsa_handle);
            return false;
        }
    }
    return true;
}

static void *render_thread_main(void *arg) {
    (void)arg;
    const uint32_t chans = atomic_load_explicit(&g_channels, memory_order_acquire);
    const uint32_t frames = g_chunk_frames;
    const size_t want = (size_t)frames * (size_t)chans;

    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        if (atomic_load_explicit(&g_running, memory_order_acquire) == 0) {
            if (atomic_exchange_explicit(&g_flush_req, 0, memory_order_acq_rel) != 0) {
                render_flush_backend();
            }
            sleep_ms(5);
            continue;
        }

        uint64_t from = atomic_load_explicit(&g_taken, memory_order_relaxed);
        uint64_t to   = atomic_load_explicit(&g_put, memory_order_acquire);
        uint64_t avail = to - from;
        size_t have = avail < want ? (size_t)avail : want;
        for (size_t i = 0; i < have; i++) {
            g_chunk[i] = g_ring[(from + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)];
        }
        if (have < want) {
            memset(g_chunk + have, 0, (want - have) * sizeof(int16_t));
        }
        atomic_store_explicit(&g_taken, from + have, memory_order_release);

        bool ok = false;
        if (g_backend == BACKEND_PULSE && g_pa_handle) {
            int err = 0;
            ok = (g_pulse.simple_write(g_pa_handle, g_chunk, want * sizeof(int16_t), &err) >= 0);
        } else if (g_backend == BACKEND_ALSA && g_alsa_handle) {
            ok = write_alsa_chunk(g_chunk, frames, chans);
        }

        if (!ok && !atomic_load_explicit(&g_stop, memory_order_acquire)) {
            sleep_ms(10);
        }
    }

    render_flush_backend();
    return NULL;
}

static void close_locked(void) {
    if (g_open) {
        atomic_store_explicit(&g_running, 0, memory_order_release);
        atomic_store_explicit(&g_stop, 1, memory_order_release);
        (void)pthread_join(g_thread, NULL);
        g_open = false;
    }
    if (g_pa_handle) {
        g_pulse.simple_free(g_pa_handle);
        g_pa_handle = NULL;
    }
    if (g_alsa_handle) {
        (void)g_alsa.pcm_close(g_alsa_handle);
        g_alsa_handle = NULL;
    }
    g_backend = BACKEND_NONE;
    g_rate = 0;
    g_chunk_frames = 0;
    atomic_store_explicit(&g_channels, 0, memory_order_release);
    atomic_store_explicit(&g_put, 0, memory_order_relaxed);
    atomic_store_explicit(&g_taken, 0, memory_order_relaxed);
    atomic_store_explicit(&g_running, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
    atomic_store_explicit(&g_flush_req, 0, memory_order_relaxed);
}

uint64_t blood_audio_outputs(uint8_t *to, size_t room) {
    if (!to || room == 0) return 0;
    pthread_mutex_lock(&g_ctrl_mu);
    bool avail = probe_any_output_locked();
    pthread_mutex_unlock(&g_ctrl_mu);
    if (!avail) return 0;

    static const char k_default[] = "Default\n";
    const size_t len = sizeof(k_default) - 1u;
    if (room < len) return 0;
    memcpy(to, k_default, len);
    return (uint64_t)len;
}

int32_t blood_audio_open(const uint8_t *name, size_t len, uint32_t rate, uint32_t chans) {
    pthread_mutex_lock(&g_ctrl_mu);
    close_locked();

    if (rate < BLOOD_AUDIO_MIN_RATE || rate > BLOOD_AUDIO_MAX_RATE ||
        chans < BLOOD_AUDIO_MIN_CHANNELS || chans > BLOOD_AUDIO_MAX_CHANNELS) {
        pthread_mutex_unlock(&g_ctrl_mu);
        return -1;
    }
    if (len > 0 && !name) {
        pthread_mutex_unlock(&g_ctrl_mu);
        return -1;
    }

    char dev_buf[256];
    const char *dev = NULL;
    if (len > 0 && len < sizeof(dev_buf) && memchr(name, 0, len) == NULL) {
        memcpy(dev_buf, name, len);
        dev_buf[len] = '\0';
        if (strcmp(dev_buf, "Default") != 0) {
            dev = dev_buf;
        }
    }

    blood_pa_simple *pa = pulse_open_stream(dev, rate, chans);
    if (pa) {
        g_pa_handle = pa;
        g_backend = BACKEND_PULSE;
    } else {
        blood_snd_pcm_t *pcm = alsa_open_stream(dev, rate, chans);
        if (pcm) {
            g_alsa_handle = pcm;
            g_backend = BACKEND_ALSA;
        }
    }

    if (g_backend == BACKEND_NONE) {
        pthread_mutex_unlock(&g_ctrl_mu);
        return -1;
    }

    uint32_t frames = rate / 50u; /* ~20 ms chunk */
    if (frames < CHUNK_SHORTEST) frames = CHUNK_SHORTEST;
    if (frames > CHUNK_LONGEST) frames = CHUNK_LONGEST;

    g_rate = rate;
    g_chunk_frames = frames;
    atomic_store_explicit(&g_put, 0, memory_order_relaxed);
    atomic_store_explicit(&g_taken, 0, memory_order_relaxed);
    atomic_store_explicit(&g_running, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
    atomic_store_explicit(&g_flush_req, 0, memory_order_relaxed);
    atomic_store_explicit(&g_channels, chans, memory_order_release);

    if (pthread_create(&g_thread, NULL, render_thread_main, NULL) != 0) {
        close_locked();
        pthread_mutex_unlock(&g_ctrl_mu);
        return -1;
    }

    g_open = true;
    pthread_mutex_unlock(&g_ctrl_mu);
    return 0;
}

uint64_t blood_audio_put(const int16_t *from, size_t count) {
    uint32_t chans = atomic_load_explicit(&g_channels, memory_order_acquire);
    if (chans == 0 || !from || count == 0) return 0;
    uint64_t at   = atomic_load_explicit(&g_put, memory_order_relaxed);
    uint64_t cons = atomic_load_explicit(&g_taken, memory_order_acquire);
    uint64_t used = at - cons;
    size_t room = used < BLOOD_AUDIO_RING_SAMPLES ? (size_t)(BLOOD_AUDIO_RING_SAMPLES - used) : 0;
    if (count > room) count = room;
    count -= count % chans;
    for (size_t i = 0; i < count; i++) {
        g_ring[(at + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)] = from[i];
    }
    atomic_store_explicit(&g_put, at + count, memory_order_release);
    return (uint64_t)count;
}

int32_t blood_audio_run(uint32_t on) {
    pthread_mutex_lock(&g_ctrl_mu);
    if (!g_open) {
        pthread_mutex_unlock(&g_ctrl_mu);
        return -1;
    }
    if (on) {
        atomic_store_explicit(&g_flush_req, 0, memory_order_release);
        atomic_store_explicit(&g_running, 1, memory_order_release);
    } else {
        atomic_store_explicit(&g_running, 0, memory_order_release);
        atomic_store_explicit(&g_flush_req, 1, memory_order_release);
    }
    pthread_mutex_unlock(&g_ctrl_mu);
    return 0;
}

uint64_t blood_audio_done(void) {
    uint32_t chans = atomic_load_explicit(&g_channels, memory_order_acquire);
    return chans ? atomic_load_explicit(&g_taken, memory_order_acquire) / chans : 0;
}

void blood_audio_close(void) {
    pthread_mutex_lock(&g_ctrl_mu);
    close_locked();
    pthread_mutex_unlock(&g_ctrl_mu);
}

// SPDX-License-Identifier: GPL-2.0-or-later
//
// macOS CoreAudio / AudioToolbox backend for `pkg/audio`.
// The caller pushes 16-bit signed PCM samples into a lock-free SPSC ring;
// the real-time AudioQueue callback drains them with zero allocations or callbacks into Blood.

#import <AudioToolbox/AudioToolbox.h>
#import <CoreAudio/CoreAudio.h>
#import <Foundation/Foundation.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../audio_abi.h"

enum { PARTS = 3, SHORTEST = 256, LONGEST = 4096 };

static int16_t ring[BLOOD_AUDIO_RING_SAMPLES];
static _Atomic uint64_t put_pos, taken_pos;
static _Atomic uint32_t channels;
static AudioQueueRef queue;
static AudioQueueBufferRef parts[PARTS];
static bool primed;

static CFStringRef name_of(AudioObjectID device, AudioObjectPropertySelector what) {
    AudioObjectPropertyAddress at = {what, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain};
    CFStringRef s = NULL;
    UInt32 size = sizeof s;
    return AudioObjectGetPropertyData(device, &at, 0, NULL, &size, &s) == noErr ? s : NULL;
}

static bool plays(AudioObjectID device) {
    AudioObjectPropertyAddress at = {kAudioDevicePropertyStreams, kAudioObjectPropertyScopeOutput,
                                     kAudioObjectPropertyElementMain};
    UInt32 size = 0;
    return AudioObjectGetPropertyDataSize(device, &at, 0, NULL, &size) == noErr && size > 0;
}

// All devices of the system, the default output first. The caller frees the list.
static AudioObjectID *devices(size_t *count) {
    AudioObjectPropertyAddress all = {kAudioHardwarePropertyDevices, kAudioObjectPropertyScopeGlobal,
                                      kAudioObjectPropertyElementMain};
    AudioObjectPropertyAddress chosen = {kAudioHardwarePropertyDefaultOutputDevice, kAudioObjectPropertyScopeGlobal,
                                         kAudioObjectPropertyElementMain};
    UInt32 size = 0;
    *count = 0;
    if (AudioObjectGetPropertyDataSize(kAudioObjectSystemObject, &all, 0, NULL, &size) != noErr || size == 0) return NULL;
    AudioObjectID *list = calloc(1, size);
    if (!list) return NULL;
    if (AudioObjectGetPropertyData(kAudioObjectSystemObject, &all, 0, NULL, &size, list) != noErr) {
        free(list);
        return NULL;
    }
    *count = size / sizeof *list;
    AudioObjectID first = 0;
    size = sizeof first;
    if (AudioObjectGetPropertyData(kAudioObjectSystemObject, &chosen, 0, NULL, &size, &first) == noErr)
        for (size_t i = 1; i < *count; i++)
            if (list[i] == first) {
                memmove(list + 1, list, i * sizeof *list);
                list[0] = first;
                break;
            }
    return list;
}

// Writes newline-separated UTF-8 output names (default first) and returns byte count.
uint64_t blood_audio_outputs(uint8_t *to, size_t room) {
    if (!to || room == 0) return 0;
    size_t used = 0, count = 0;
    AudioObjectID *list = devices(&count);
    for (size_t i = 0; i < count; i++) {
        if (!plays(list[i])) continue;
        CFStringRef s = name_of(list[i], kAudioObjectPropertyName);
        if (!s) continue;
        char name[512];
        if (CFStringGetCString(s, name, sizeof name, kCFStringEncodingUTF8)) {
            for (char *p = name; *p; p++) {
                if (*p == '\n' || *p == '\r') *p = ' ';
            }
            size_t len = strlen(name);
            if (len > 0 && len + 1 <= room - used) {
                memcpy(to + used, name, len);
                to[used + len] = '\n';
                used += len + 1;
            }
        }
        CFRelease(s);
    }
    free(list);
    return (uint64_t)used;
}

// Real-time AudioQueue callback: lock-free SPSC consumer.
static void fill(void *user, AudioQueueRef q, AudioQueueBufferRef part) {
    (void)user;
    uint64_t from = atomic_load_explicit(&taken_pos, memory_order_relaxed);
    uint64_t to = atomic_load_explicit(&put_pos, memory_order_acquire);
    size_t want = part->mAudioDataBytesCapacity / sizeof(int16_t);
    uint64_t avail = to - from;
    size_t have = avail < want ? (size_t)avail : want;
    int16_t *out = part->mAudioData;
    for (size_t i = 0; i < have; i++) out[i] = ring[(from + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)];
    if (have < want) memset(out + have, 0, (want - have) * sizeof *out);
    part->mAudioDataByteSize = (UInt32)(want * sizeof *out);
    atomic_store_explicit(&taken_pos, from + have, memory_order_release);
    AudioQueueEnqueueBuffer(q, part, 0, NULL);
}

void blood_audio_close(void) {
    if (queue) {
        AudioQueueStop(queue, true);
        AudioQueueDispose(queue, true);
        queue = NULL;
    }
    for (int i = 0; i < PARTS; i++) parts[i] = NULL;
    primed = false;
    atomic_store_explicit(&channels, 0, memory_order_release);
    atomic_store_explicit(&put_pos, 0, memory_order_relaxed);
    atomic_store_explicit(&taken_pos, 0, memory_order_relaxed);
}

// Opens the named output (or default when len == 0). Returns 0, or a non-zero status code.
int32_t blood_audio_open(const uint8_t *name, size_t len, uint32_t rate, uint32_t chans) {
    blood_audio_close();
    if (rate < BLOOD_AUDIO_MIN_RATE || rate > BLOOD_AUDIO_MAX_RATE ||
        chans < BLOOD_AUDIO_MIN_CHANNELS || chans > BLOOD_AUDIO_MAX_CHANNELS)
        return -1;
    if (len > 0 && (!name || len > (size_t)INT32_MAX)) return -1;

    atomic_store_explicit(&put_pos, 0, memory_order_relaxed);
    atomic_store_explicit(&taken_pos, 0, memory_order_relaxed);
    AudioStreamBasicDescription d = {
        .mSampleRate = rate,
        .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
        .mBytesPerPacket = 2u * chans,
        .mFramesPerPacket = 1u,
        .mBytesPerFrame = 2u * chans,
        .mChannelsPerFrame = chans,
        .mBitsPerChannel = 16u,
    };
    OSStatus bad = AudioQueueNewOutput(&d, fill, NULL, NULL, NULL, 0, &queue);
    if (bad != noErr) {
        queue = NULL;
        return (int32_t)bad;
    }
    if (len > 0) {
        CFStringRef wanted = CFStringCreateWithBytes(NULL, name, (CFIndex)len, kCFStringEncodingUTF8, false);
        size_t count = 0;
        AudioObjectID *list = devices(&count);
        for (size_t i = 0; wanted && i < count; i++) {
            CFStringRef s = plays(list[i]) ? name_of(list[i], kAudioObjectPropertyName) : NULL;
            bool same = s && CFEqual(s, wanted);
            if (s) CFRelease(s);
            if (!same) continue;
            CFStringRef uid = name_of(list[i], kAudioDevicePropertyDeviceUID);
            if (uid) {
                AudioQueueSetProperty(queue, kAudioQueueProperty_CurrentDevice, &uid, sizeof uid);
                CFRelease(uid);
            }
            break;
        }
        free(list);
        if (wanted) CFRelease(wanted);
    }
    // Each queued buffer is ~20 ms (1/50 s).
    uint32_t frames = rate / 50u;
    if (frames < SHORTEST) frames = SHORTEST;
    if (frames > LONGEST) frames = LONGEST;
    for (int i = 0; i < PARTS; i++) {
        bad = AudioQueueAllocateBuffer(queue, frames * 2u * chans, &parts[i]);
        if (bad != noErr) {
            blood_audio_close();
            return (int32_t)bad;
        }
    }
    primed = false;
    atomic_store_explicit(&channels, chans, memory_order_release);
    return 0;
}

// Copies as many whole-frame samples as fit in the ring and returns the sample count accepted.
uint64_t blood_audio_put(const int16_t *from, size_t count) {
    uint32_t chans = atomic_load_explicit(&channels, memory_order_acquire);
    if (!queue || chans == 0 || !from || count == 0) return 0;
    uint64_t at = atomic_load_explicit(&put_pos, memory_order_relaxed);
    uint64_t cons = atomic_load_explicit(&taken_pos, memory_order_acquire);
    uint64_t used = at - cons;
    size_t room = used < BLOOD_AUDIO_RING_SAMPLES ? (size_t)(BLOOD_AUDIO_RING_SAMPLES - used) : 0;
    if (count > room) count = room;
    count -= count % chans;
    for (size_t i = 0; i < count; i++) ring[(at + i) & (BLOOD_AUDIO_RING_SAMPLES - 1u)] = from[i];
    atomic_store_explicit(&put_pos, at + count, memory_order_release);
    return (uint64_t)count;
}

// Starts/resumes (`on != 0`) or pauses (`on == 0`). Enqueues initial buffers only once after `open`.
int32_t blood_audio_run(uint32_t on) {
    if (!queue) return -1;
    if (!on) return (int32_t)AudioQueuePause(queue);
    if (!primed) {
        primed = true;
        for (int i = 0; i < PARTS; i++) fill(NULL, queue, parts[i]);
    }
    return (int32_t)AudioQueueStart(queue, NULL);
}

// Frames consumed by the output since `open`, or 0 when closed.
uint64_t blood_audio_done(void) {
    uint32_t chans = atomic_load_explicit(&channels, memory_order_acquire);
    return chans ? atomic_load_explicit(&taken_pos, memory_order_acquire) / chans : 0;
}

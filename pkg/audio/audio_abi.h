/* Shared C ABI for `pkg/audio` (`namespace audio`).
 *
 * One stream of interleaved 16-bit signed PCM samples to one system output.
 * The caller pushes samples into a lock-free SPSC ring; the OS audio thread
 * drains them with zero C-to-Blood callbacks.
 */
#ifndef BLOOD_AUDIO_ABI_H
#define BLOOD_AUDIO_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    BLOOD_AUDIO_RING_SAMPLES = 1u << 17, /* 131072 int16 samples (~8.19 s stereo @ 8 kHz) */
    BLOOD_AUDIO_MIN_RATE     = 1000u,
    BLOOD_AUDIO_MAX_RATE     = 384000u,
    BLOOD_AUDIO_MIN_CHANNELS = 1u,
    BLOOD_AUDIO_MAX_CHANNELS = 2u,
};

/* Writes newline-separated UTF-8 output device names (default first) into `to[0..room]`.
 * Returns the number of bytes written. Returns 0 when no output is available.
 */
uint64_t blood_audio_outputs(uint8_t *to, size_t room);

/* Closes any active stream and opens the named output (or default when `len == 0`)
 * for signed 16-bit PCM at `rate` Hz (`[1000, 384000]`) and `channels` (`1` or `2`).
 * Returns 0 on success, non-zero on error.
 */
int32_t blood_audio_open(const uint8_t *name, size_t len, uint32_t rate, uint32_t channels);

/* Copies as many whole-frame samples from `from[0..count]` into the ring as fit.
 * Returns the number of `int16_t` samples accepted (always a multiple of `channels`).
 */
uint64_t blood_audio_put(const int16_t *from, size_t count);

/* Starts/resumes playback (`on != 0`) or pauses (`on == 0`).
 * Returns 0 on success, non-zero on error or when no stream is open.
 */
int32_t blood_audio_run(uint32_t on);

/* Returns the number of frames consumed by the output since `open`, or 0 when closed. */
uint64_t blood_audio_done(void);

/* Stops playback, releases OS audio resources, and resets stream state. Safe when closed. */
void blood_audio_close(void);

#ifdef __cplusplus
}
#endif

#endif /* BLOOD_AUDIO_ABI_H */

# audio

Standalone cross-platform PCM audio output package (`namespace audio`; `caps: []`) for single-stream interleaved 16-bit signed PCM playback.

## Architecture

- **Zero C-to-Blood callbacks:** the caller pushes interleaved `i16` samples into a lock-free SPSC ring (`1 << 17` samples, ~8.19 s of stereo at 8 kHz), and each platform's OS audio thread drains the ring directly in C. Consumers only need `allow_ffi: true` (no `allow_callbacks`).
- **Capability-gated `Host` service:**
  - `audio.Host.Live` — backed by `audio.AudioSys` (short-circuits cleanly on WebAssembly).
  - `audio.Host.Null` — silent no-op host (0 outputs, `open`/`run` return `false`, `done` = 0).
  - `audio.Host.Memory` + `audio.MemoryAudioCtrl` — deterministic stateful in-memory SPSC test double with configurable device list, ring capacity, whole-frame rounding, `drain(frames)`, pause/resume, and close/reopen tracking.

## API

```blood
provide { audio.AudioSys } { provide { audio.Host.Live } {
    let devs = audio.outputs()               // output names, default first; empty if unavailable
    if audio.open("", 8000u32, 2u32) {       // "" opens default output; rate 1000..=384000, channels 1..=2
        defer audio.close()
        let taken = audio.put(samples, 0u64) // accepts whole frames up to ring capacity
        let _ = audio.run(true)              // start/resume; run(false) pauses
        let frames = audio.done()            // frames consumed by the output
    }
} }
```

## Platform Backends

- **macOS (`mac/audio_mac.m`):** CoreAudio device enumeration + AudioToolbox `AudioQueue` with lock-free `fill()` callback (`AudioToolbox`, `CoreAudio`, `Foundation`).
- **Linux (`linux/audio_linux.c`):** Pure C11 with zero build-time audio `-dev` packages (`-ldl -lpthread` only). Runtime-`dlopen`s `libpulse-simple.so.0` (works on both PipeWire via `pipewire-pulse` and PulseAudio), falls back to `libasound.so.2` (ALSA PCM), and degrades cleanly to headless silence when neither library or audio device is available.
- **Windows (`win/audio_win.c`):** WASAPI shared-mode render (`IMMDeviceEnumerator`, `IAudioClient`, `IAudioRenderClient`, `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM`) on a dedicated MTA render thread (`ole32`, `avrt`, `mmdevapi`).

## Check & Test

```sh
# From repository root (workspace)
blood check
blood test pkg/audio/audio_tests.blood

# Or from inside pkg/audio
cd pkg/audio
blood check
blood test audio_tests.blood
```

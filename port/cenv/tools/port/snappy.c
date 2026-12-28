/* cenv/tools/port/snappy.c: the reading half of snappy (the original is C++). Written from format_description.txt. */
#include <snappy-c.h>
#include <stdint.h>

/* The length in front of the data, 1 to 5 bytes. Returns the bytes used, 0 if it is not valid. */
static size_t length_at(const uint8_t *in, size_t n, uint32_t *v) {
  uint32_t r = 0;
  for (size_t i = 0; i < 5 && i < n; i++) {
    if (i == 4 && in[i] > 15) return 0;
    r |= (uint32_t)(in[i] & 127) << (7 * i);
    if (in[i] < 128) { *v = r; return i + 1; }
  }
  return 0;
}

/* out may be NULL: then the data is only checked. */
static snappy_status expand(const uint8_t *in, size_t n, uint8_t *out) {
  uint32_t size, at = 0, len, off; size_t i = length_at(in, n, &size);
  if (!i) return SNAPPY_INVALID_INPUT;
  while (i < n) {
    uint32_t tag = in[i++], more = (tag & 3) == 0 ? (tag >> 2 < 60 ? 0 : (tag >> 2) - 59) : (tag & 3) == 3 ? 4 : tag & 3, v = 0;
    if (more > n - i) return SNAPPY_INVALID_INPUT;
    for (uint32_t k = 0; k < more; k++) v |= (uint32_t)in[i + k] << (8 * k);
    i += more;
    if ((tag & 3) == 0) { /* literal bytes */
      len = more ? v : tag >> 2;
      if (len >= size - at || len >= n - i) return SNAPPY_INVALID_INPUT;
      len++;
      if (out) for (uint32_t k = 0; k < len; k++) out[at + k] = in[i + k];
      i += len;
    } else { /* a copy of earlier output */
      if ((tag & 3) == 1) { len = 4 + (tag >> 2 & 7); off = (tag >> 5) << 8 | v; } else { len = 1 + (tag >> 2); off = v; }
      if (off == 0 || off > at || len > size - at) return SNAPPY_INVALID_INPUT;
      if (out) for (uint32_t k = 0; k < len; k++) out[at + k] = out[at + k - off];
    }
    at += len;
  }
  return at == size ? SNAPPY_OK : SNAPPY_INVALID_INPUT;
}

snappy_status snappy_uncompressed_length(const char *compressed, size_t compressed_length, size_t *result) {
  uint32_t v;
  if (!length_at((const uint8_t *)compressed, compressed_length, &v)) return SNAPPY_INVALID_INPUT;
  *result = v;
  return SNAPPY_OK;
}

snappy_status snappy_uncompress(const char *compressed, size_t compressed_length, char *uncompressed, size_t *uncompressed_length) {
  uint32_t v; snappy_status s;
  if (!length_at((const uint8_t *)compressed, compressed_length, &v)) return SNAPPY_INVALID_INPUT;
  if (*uncompressed_length < v) return SNAPPY_BUFFER_TOO_SMALL;
  s = expand((const uint8_t *)compressed, compressed_length, (uint8_t *)uncompressed);
  if (s == SNAPPY_OK) *uncompressed_length = v;
  return s;
}

snappy_status snappy_validate_compressed_buffer(const char *compressed, size_t compressed_length) {
  return expand((const uint8_t *)compressed, compressed_length, 0);
}

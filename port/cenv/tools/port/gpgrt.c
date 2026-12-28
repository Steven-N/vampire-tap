/* cenv/tools/port/gpgrt.c: the part of libgpg-error's runtime (gpgrt) that libgcrypt and b64dec.c call. The original has locks for threads and
   its own stdio; the port has one thread, and the only stream is the memory stream of gcry_get_config. */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gpg-error.h>

void gpg_err_set_errno(int err) { errno = err; }

void *_gpgrt_calloc(size_t n, size_t m) { return calloc(n, m); }
char *_gpgrt_strdup(const char *s) { size_t n = strlen(s) + 1; char *p = malloc(n); return p ? memcpy(p, s, n) : 0; }
void _gpgrt_free(void *p) { int e = errno; free(p); errno = e; }

gpg_err_code_t gpgrt_lock_init(gpgrt_lock_t *l) { (void)l; return 0; }
gpg_err_code_t gpgrt_lock_lock(gpgrt_lock_t *l) { (void)l; return 0; }
gpg_err_code_t gpgrt_lock_unlock(gpgrt_lock_t *l) { (void)l; return 0; }
gpg_err_code_t gpgrt_lock_destroy(gpgrt_lock_t *l) { (void)l; return 0; }
void gpgrt_get_syscall_clamp(void (**pre)(void), void (**post)(void)) { *pre = *post = 0; }

/* The memory stream. The header's struct has no use here, so a gpgrt_stream_t points to one of these. */
struct mem { char *p; size_t len, room; int failed; };
gpgrt_stream_t gpgrt_fopenmem(size_t limit, const char *mode) { (void)limit; (void)mode; return (gpgrt_stream_t)calloc(1, sizeof(struct mem)); }
static int grow(struct mem *f, size_t more) {
  size_t room = f->len + more + 1; char *p;
  if (room <= f->room) return 1;
  room = room * 2; p = realloc(f->p, room);
  if (!p) { f->failed = 1; return 0; }
  f->p = p; f->room = room;
  return 1;
}
size_t gpgrt_fwrite(const void *p, size_t size, size_t n, gpgrt_stream_t s) {
  struct mem *f = (struct mem *)s;
  if (!size || !n || !grow(f, size * n)) return 0;
  memcpy(f->p + f->len, p, size * n); f->len += size * n;
  return n;
}
int gpgrt_fprintf(gpgrt_stream_t s, const char *fmt, ...) {
  struct mem *f = (struct mem *)s; va_list ap; int n;
  va_start(ap, fmt); n = vsnprintf(0, 0, fmt, ap); va_end(ap);
  if (n < 0 || !grow(f, (size_t)n)) { f->failed = 1; return -1; }
  va_start(ap, fmt); vsnprintf(f->p + f->len, (size_t)n + 1, fmt, ap); va_end(ap);
  f->len += (size_t)n;
  return n;
}
int gpgrt_ferror(gpgrt_stream_t s) { return ((struct mem *)s)->failed; }
void gpgrt_rewind(gpgrt_stream_t s) { ((struct mem *)s)->failed = 0; }
int gpgrt_fclose(gpgrt_stream_t s) { if (s) { free(((struct mem *)s)->p); free(s); } return 0; }
int gpgrt_fclose_snatch(gpgrt_stream_t s, void **data, size_t *len) { struct mem *f = (struct mem *)s; *data = f->p; if (len) *len = f->len; free(f); return 0; }

/* The log goes to standard error */
static void (*after[4])(int); static int nafter, line_open;
void gpgrt_add_post_log_func(void (*f)(int)) { if (nafter < 4) after[nafter++] = f; }
void gpgrt_logv_domain(const char *domain, int level, const char *prefix, const void *buffer, size_t length, const char *fmt, va_list ap) {
  (void)domain; (void)buffer; (void)length;
  if (line_open && level != GPGRT_LOGLVL_CONT) putc('\n', stderr);
  line_open = 0;
  if (level == GPGRT_LOGLVL_FATAL) fputs("Fatal: ", stderr);
  else if (level == GPGRT_LOGLVL_BUG) fputs("Ohhhh jeeee: ", stderr);
  else if (level == GPGRT_LOGLVL_DEBUG) fputs("DBG: ", stderr);
  if (prefix) fputs(prefix, stderr);
  if (fmt) { vfprintf(stderr, fmt, ap); if (*fmt && fmt[strlen(fmt) - 1] != '\n') line_open = 1; }
  if (level != GPGRT_LOGLVL_FATAL && level != GPGRT_LOGLVL_BUG) return;
  if (line_open) putc('\n', stderr);
  while (nafter) after[--nafter](level);
  if (level == GPGRT_LOGLVL_FATAL) exit(2);
  abort();
}
void _gpgrt__log_assert(const char *expr, const char *file, int line, const char *func) {
  fprintf(stderr, "Ohhhh jeeee: Assertion \"%s\" in %s failed (%s:%d)\n", expr, func ? func : "?", file, line);
  abort();
}

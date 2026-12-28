/* cenv/tools/port/posix.c: a few functions of macOS's C library that only c-ares and libssh call. Written for the port.
   glob takes *, ?, [...], a backslash and ~; its order is by bytes. getservby... read /etc/services, as macOS does without a directory service.
   test-posix.c compares them with the system's own. */
#include <dirent.h>
#include <errno.h>
#include <glob.h>
#include <netdb.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

/* One set, from after the `[`. As on macOS only `!` turns it round and there are no [:names:]. Returns the end of the set, or 0 if it has none. */
static const char *set(const char *p, unsigned char c, int esc, int *hit) {
  int no = *p == '!', first = 1;
  *hit = 0;
  for (p += no; *p && (*p != ']' || first); first = 0) {
    unsigned char a, b;
    if (*p == '\\' && esc && p[1]) p++;
    a = b = (unsigned char)*p++;
    if (*p == '-' && p[1] && p[1] != ']') {
      p++;
      if (*p == '\\' && esc && p[1]) p++;
      b = (unsigned char)*p++;
    }
    if (a <= c && c <= b) *hit = 1;
  }
  if (!*p) return 0;
  *hit ^= no;
  return p + 1;
}

static int fits(const char *p, const char *end, const char *s, int esc) {
  while (p < end) {
    if (*p == '*') {
      while (p < end && *p == '*') p++;
      for (;; s++) {
        if (fits(p, end, s, esc)) return 1;
        if (!*s) return 0;
      }
    }
    if (!*s) return 0;
    if (*p == '[') {
      int hit;
      const char *e = set(p + 1, (unsigned char)*s, esc, &hit);
      if (e && e <= end) {
        if (!hit) return 0;
        p = e, s++;
        continue;
      }
    }
    if (*p == '?') { p++, s++; continue; }
    if (*p == '\\' && esc && p + 1 < end) p++;
    if (*p++ != *s++) return 0;
  }
  return !*s;
}

static int magic(const char *p, const char *end, int esc) {
  for (int hit; p < end; p++) {
    const char *e;
    if (*p == '*' || *p == '?') return 1;
    if (*p == '[' && (e = set(p + 1, 'a', esc, &hit)) && e <= end) return 1;
    if (*p == '\\' && esc && p + 1 < end) p++;
  }
  return 0;
}

static int add(glob_t *g, const char *path, int dir) {
  size_t n = strlen(path), k = g->gl_offs + g->gl_pathc;
  char **v = realloc(g->gl_pathv, (k + 2) * sizeof *v), *s;
  if (!v) return GLOB_NOSPACE;
  if (!g->gl_pathv) for (size_t i = 0; i < g->gl_offs; i++) v[i] = 0;
  g->gl_pathv = v;
  v[k] = 0;
  if (!(s = malloc(n + 2))) return GLOB_NOSPACE;
  memcpy(s, path, n + 1);
  if (dir) strcpy(s + n, "/");
  v[k] = s, v[k + 1] = 0;
  g->gl_pathc++;
  return 0;
}

/* `at` is what has been found so far; `p` is what is left of the pattern */
static int walk(glob_t *g, char *at, size_t n, const char *p, int flags, int (*err)(const char *, int)) {
  int esc = !(flags & GLOB_NOESCAPE);
  struct stat st;
  for (;;) {
    while (*p == '/') { if (n + 2 > 1024) return 0; at[n++] = *p++; }
    at[n] = 0;
    if (!*p) {
      if (lstat(n ? at : ".", &st)) return 0;
      if (n && at[n - 1] == '/' && !S_ISDIR(st.st_mode)) return 0;
      g->gl_matchc++;
      return add(g, at, (flags & GLOB_MARK) && n && at[n - 1] != '/' && !stat(at, &st) && S_ISDIR(st.st_mode));
    }
    const char *end = p + strcspn(p, "/");
    if (magic(p, end, esc)) {
      DIR *d = opendir(n ? at : ".");
      if (!d) return errno != ENOENT && errno != ENOTDIR && ((err && err(at, errno)) || (flags & GLOB_ERR)) ? GLOB_ABORTED : 0;
      int rc = 0;
      for (struct dirent *e; !rc && (e = readdir(d));) {
        size_t m = strlen(e->d_name);
        if ((e->d_name[0] == '.' && *p != '.') || !fits(p, end, e->d_name, esc) || n + m + 2 > 1024) continue;
        memcpy(at + n, e->d_name, m + 1);
        rc = walk(g, at, n + m, end, flags, err);
      }
      closedir(d);
      return rc;
    }
    for (; p < end; p++) {
      if (*p == '\\' && esc && p + 1 < end) p++;
      if (n + 2 > 1024) return 0;
      at[n++] = *p;
    }
  }
}

static int order(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int glob(const char *pattern, int flags, int (*err)(const char *, int), glob_t *g) {
  char at[1025], *full = 0;
  if (!(flags & GLOB_APPEND)) { g->gl_pathc = 0; g->gl_pathv = 0; if (!(flags & GLOB_DOOFFS)) g->gl_offs = 0; }
  size_t before = g->gl_pathc;
  g->gl_matchc = 0, g->gl_flags = flags & ~GLOB_MAGCHAR, g->gl_errfunc = err;
  if ((flags & GLOB_TILDE) && *pattern == '~') {
    size_t n = strcspn(pattern + 1, "/");
    const char *home = n ? 0 : getenv("HOME");
    char *name = strndup(pattern + 1, n);
    if (!home || !*home) { struct passwd *w = name && n ? getpwnam(name) : getpwuid(getuid()); home = w ? w->pw_dir : 0; }
    free(name);
    if (home && (full = malloc(strlen(home) + strlen(pattern) + 1))) { strcpy(full, home); strcat(full, pattern + 1 + n); }
  }
  const char *p = full ? full : pattern;
  int has = magic(p, p + strlen(p), !(flags & GLOB_NOESCAPE));
  if (has) g->gl_flags |= GLOB_MAGCHAR;
  int rc = *p ? walk(g, at, 0, p, flags, err) : 0;
  if (!rc && g->gl_pathc == before) rc = (flags & GLOB_NOCHECK) || ((flags & GLOB_NOMAGIC) && !has) ? add(g, pattern, 0) : GLOB_NOMATCH;
  else if (!rc && !(flags & GLOB_NOSORT)) qsort(g->gl_pathv + g->gl_offs + before, g->gl_pathc - before, sizeof(char *), order);
  free(full);
  return rc;
}

void globfree(glob_t *g) {
  if (!g->gl_pathv) return;
  for (size_t i = 0; i < g->gl_pathc; i++) free(g->gl_pathv[g->gl_offs + i]);
  free(g->gl_pathv);
  g->gl_pathv = 0;
}

int tcgetattr(int fd, struct termios *t) { return ioctl(fd, TIOCGETA, t); }
speed_t cfgetispeed(const struct termios *t) { return t->c_ispeed; }
speed_t cfgetospeed(const struct termios *t) { return t->c_ospeed; }
int tcsetattr(int fd, int how, const struct termios *t) {
  switch (how & ~0x10) {
    case TCSANOW: return ioctl(fd, TIOCSETA, t);
    case TCSADRAIN: return ioctl(fd, TIOCSETAW, t);
    case TCSAFLUSH: return ioctl(fd, TIOCSETAF, t);
  }
  errno = EINVAL;
  return -1;
}

/* A line of /etc/services: `name port/protocol other names`. The answer stays until the next call. */
static struct servent *service(const char *name, int port, const char *proto) {
  static struct servent s;
  static char line[1024], *also[36];
  FILE *f = fopen("/etc/services", "r");
  if (!f) return 0;
  while (fgets(line, sizeof line, f)) {
    char *rest = 0, *w, *slash;
    line[strcspn(line, "#\n")] = 0;
    if (!(s.s_name = strtok_r(line, " \t", &rest)) || !(w = strtok_r(0, " \t", &rest)) || !(slash = strchr(w, '/'))) continue;
    *slash = 0;
    s.s_port = htons((uint16_t)atoi(w)), s.s_proto = slash + 1, s.s_aliases = also;
    int n = 0, hit = name ? !strcmp(name, s.s_name) : port == s.s_port;
    while (n < 35 && (w = strtok_r(0, " \t", &rest))) { also[n++] = w; if (name && !strcmp(name, w)) hit = 1; }
    also[n] = 0;
    if (hit && (!proto || !strcmp(proto, s.s_proto))) { fclose(f); return &s; }
  }
  fclose(f);
  return 0;
}
struct servent *getservbyname(const char *name, const char *proto) { return service(name, 0, proto); }
struct servent *getservbyport(int port, const char *proto) { return service(0, port, proto); }

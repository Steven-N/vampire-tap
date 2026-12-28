/* test-posix.c: compares glob, getservbyname and getservbyport of posix.c with macOS's own, in the directory given as argument. */
#include <glob.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <fcntl.h>
#define glob p_glob
#define globfree p_globfree
#define tcgetattr p_tcgetattr
#define tcsetattr p_tcsetattr
#define cfgetispeed p_cfgetispeed
#define cfgetospeed p_cfgetospeed
#define getservbyname p_getservbyname
#define getservbyport p_getservbyport
#include P
#undef glob
#undef globfree
#undef getservbyname
#undef getservbyport
static int runs, bad;
static void one(const char *pat, int flags) {
  glob_t a = {0}, b = {0};
  int x = glob(pat, flags, 0, &a), y = p_glob(pat, flags, 0, &b), same = x == y && (x || (a.gl_pathc == b.gl_pathc && a.gl_matchc == b.gl_matchc));
  for (size_t i = 0; same && !x && i < a.gl_pathc; i++) same = !strcmp(a.gl_pathv[i], b.gl_pathv[i]);
  runs++;
  if (!same) { bad++; printf("glob %s flags %x: %d %zu, ours %d %zu\n", pat, flags, x, a.gl_pathc, y, b.gl_pathc);
    for (size_t i = 0; i < a.gl_pathc && i < 5; i++) printf("  macOS %s\n", a.gl_pathv[i]);
    for (size_t i = 0; i < b.gl_pathc && i < 5; i++) printf("  ours  %s\n", b.gl_pathv[i]); }
  globfree(&a); p_globfree(&b);
}
static int serv(struct servent *a, struct servent *b) {
  if (!a || !b) return a == b;
  if (strcmp(a->s_name, b->s_name) || a->s_port != b->s_port || strcmp(a->s_proto, b->s_proto)) return 0;
  char **p = a->s_aliases, **q = b->s_aliases;
  while (*p && *q && !strcmp(*p, *q)) p++, q++;
  return !*p && !*q;
}
int main(int n, char **v) {
  if (n < 2 || chdir(v[1])) return 2;
  const char *names[] = {"a", "b", "ab", "abc", ".hid", "x.conf", "y.conf", "10.conf", "Z.conf", "with space", "br[1]", "star*", "back\\s", "-dash", "d1/a", "d1/b.conf", "d1/.h", "d2/a", "d2/c.conf", "d2/e/f.conf"};
  mkdir("d1", 0755); mkdir("d2", 0755); mkdir("d2/e", 0755); mkdir("none", 0);
  for (size_t i = 0; i < sizeof names / sizeof *names; i++) close(open(names[i], O_CREAT | O_WRONLY, 0644));
  symlink("nowhere", "dead"); symlink("d1", "link");
  const char *pats[] = {"*", "?", "??", "a*", "*b*", "*.conf", "[xy].conf", "[!xy].conf", "[0-9]*", "[a-c]", "[]a]*", "[[:digit:]]*", "[[:upper:]]*", "[^a-z]*", ".*", ".h*", "*/", "*/*", "d?/*.conf", "*/*/*.conf",
    "d1", "d1/", "d1//a", "d1/a/", "./*.conf", "nothing", "nothing*", "nothing/*", "dead", "dead*", "link/*", "link*", "br[1]", "br\\[1\\]", "br\\[*", "star\\*", "star*", "back\\\\*", "back*", "[", "a[", "[a", "[a-", "\\a", "",
    "with*", "-*", "[a\\-c]", "[\\]]", "**", "***a", "a**c", "none/*", "none", "*/.h", "/etc/ssh/ssh_config.d/*", "/etc/host*", "/", "//", "/et[c]/hosts", "~", "~/", "~/Lib*", "~root", "~root/*", "~nobody_here/x", "~nobody_here*", "d1/../*.conf", "..", "../.", "[.]hid", "*hid"};
  int fl[] = {0, GLOB_TILDE, GLOB_MARK, GLOB_NOCHECK, GLOB_NOMAGIC, GLOB_NOESCAPE, GLOB_ERR, GLOB_TILDE | GLOB_NOCHECK};
  for (size_t i = 0; i < sizeof pats / sizeof *pats; i++) for (size_t j = 0; j < sizeof fl / sizeof *fl; j++) one(pats[i], fl[j]);
  int s = 0, sb = 0; const char *pr[] = {0, "tcp", "udp"}; /* first without a protocol: macOS remembers earlier answers */
  for (int j = 0; j < 3; j++) for (int p = 0; p < 1500; p++) { s++; struct servent *b = p_getservbyport(htons(p), pr[j]); if (!serv(getservbyport(htons(p), pr[j]), b)) { sb++; if (sb < 4) { struct servent *q = getservbyport(htons(p), pr[j]); printf("port %d/%s: %s/%s, ours %s/%s\n", p, pr[j], q ? q->s_name : "-", q ? q->s_proto : "-", b ? b->s_name : "-", b ? b->s_proto : "-"); } } }
  const char *sn[] = {"http", "ssh", "domain", "https", "www", "nothing", "sunrpc", "portmapper", "ldap", "imap", "ntp", "Http"};
  for (int j = 0; j < 3; j++) for (size_t i = 0; i < sizeof sn / sizeof *sn; i++) { s++; struct servent *b = p_getservbyname(sn[i], pr[j]); if (!serv(getservbyname(sn[i], pr[j]), b)) { sb++; printf("name %s/%s differs\n", sn[i], pr[j]); } }
  printf("glob: %d runs, %d differ; services: %d runs, %d differ\n", runs, bad, s, sb);
  return bad || sb;
}

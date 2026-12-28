/* cenv/include/unistd.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include <sys/types.h>
#include <getopt.h>
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif
#define _SC_ARG_MAX 1
#define _SC_CLK_TCK 3
#define _SC_OPEN_MAX 5
#define _SC_PAGESIZE 29
#define _SC_PAGE_SIZE _SC_PAGESIZE
#define _SC_NPROCESSORS_CONF 57
#define _SC_NPROCESSORS_ONLN 58
#define _SC_GETGR_R_SIZE_MAX 70
#define _SC_GETPW_R_SIZE_MAX 71
#define _SC_PHYS_PAGES 200
#define _SC_HOST_NAME_MAX 72
#define _PC_PIPE_BUF 6
#define _PC_NAME_MAX 4
#define _PC_PATH_MAX 5
extern char **environ;
int access(const char *, int);
unsigned alarm(unsigned);
int chdir(const char *);
int fchdir(int);
int chown(const char *, uid_t, gid_t);
int fchown(int, uid_t, gid_t);
int close(int);
int dup(int);
int dup2(int, int);
int execl(const char *, const char *, ...);
int execlp(const char *, const char *, ...);
int execv(const char *, char *const *);
int execve(const char *, char *const *, char *const *);
int execvp(const char *, char *const *);
__attribute__((noreturn)) void _exit(int);
pid_t fork(void);
pid_t vfork(void);
int fsync(int);
int ftruncate(int, off_t);
int truncate(const char *, off_t);
char *getcwd(char *, size_t);
uid_t getuid(void);
uid_t geteuid(void);
gid_t getgid(void);
gid_t getegid(void);
int setuid(uid_t);
int seteuid(uid_t);
int setreuid(uid_t, uid_t);
int setgid(gid_t);
int setegid(gid_t);
int setregid(gid_t, gid_t);
int getgroups(int, gid_t *);
int initgroups(const char *, int);
int setgroups(int, const gid_t *);
int issetugid(void);
int gethostname(char *, size_t);
int getdomainname(char *, int);
char *getlogin(void);
int getlogin_r(char *, size_t);
char *getpass(const char *);
pid_t getpid(void);
pid_t getppid(void);
pid_t getpgrp(void);
int setpgid(pid_t, pid_t);
pid_t setsid(void);
int isatty(int);
char *ttyname(int);
int link(const char *, const char *);
int symlink(const char *, const char *);
ssize_t readlink(const char *, char *, size_t);
off_t lseek(int, off_t, int);
int pipe(int *);
ssize_t pread(int, void *, size_t, off_t);
ssize_t pwrite(int, const void *, size_t, off_t);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int rmdir(const char *);
unsigned sleep(unsigned);
int usleep(useconds_t);
int unlink(const char *);
long sysconf(int);
long pathconf(const char *, int);
long fpathconf(int, int);
int getpagesize(void);
int getpeereid(int, uid_t *, gid_t *);
int getentropy(void *, size_t);
int nice(int);
int pause(void);
void sync(void);
int lockf(int, int, off_t);
int daemon(int, int);
int chroot(const char *);
int getdtablesize(void);
char *crypt(const char *, const char *);

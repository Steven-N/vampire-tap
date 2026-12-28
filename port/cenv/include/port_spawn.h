/* cenv/include/port_spawn.h: starting a program. The port has no fork; its runtime has this instead (`Cx.port_spawn` in Blood).
   Returns the number of the new program, or -1 with errno set. `search`: a name without a `/` is looked for in PATH. `envp`: 0 for our own
   environment. `dir`: where it starts, or 0. `files`: n pairs (our file or -1 for /dev/null, its number there); it has our 0, 1 and 2
   unless the list says otherwise, and nothing else. */
#pragma once
#include <sys/types.h>
pid_t port_spawn(const char *path, int search, char *const argv[], char *const envp[], const char *dir, const int (*files)[2], int n);

/* cenv/include/sys/types.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
#include "../_types.h"
#include <stdint.h>
typedef uint8_t u_int8_t;
typedef uint16_t u_int16_t;
typedef uint32_t u_int32_t;
typedef uint64_t u_int64_t;
typedef int64_t quad_t;
typedef uint64_t u_quad_t;
typedef struct _opaque_pthread_t *pthread_t;
typedef unsigned long pthread_key_t;
typedef struct { long __sig; char __opaque[40]; } pthread_mutex_t;
typedef struct { long __sig; char __opaque[8]; } pthread_mutexattr_t;
typedef struct { long __sig; char __opaque[24]; } pthread_cond_t;
typedef struct { long __sig; char __opaque[8]; } pthread_condattr_t;
typedef struct { long __sig; char __opaque[36]; } pthread_attr_t;
typedef struct { long __sig; char __opaque[124]; } pthread_rwlock_t;
typedef struct { long __sig; char __opaque[12]; } pthread_rwlockattr_t;
typedef struct { long __sig; char __opaque[4]; } pthread_once_t;
#define major(x) ((int)(((unsigned)(x) >> 24) & 0xff))
#define minor(x) ((int)((x) & 0xffffff))
#define makedev(x, y) ((dev_t)(((x) << 24) | (y)))
#include <sys/_select.h>

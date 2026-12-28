/* cenv/include/sched.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
struct sched_param { int sched_priority; char __opaque[4]; };
int sched_yield(void);

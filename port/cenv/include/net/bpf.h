/* cenv/include/net/bpf.h: written by hand for the 32-bit target of the port. Numbers and layouts follow macOS;
   pointers have 4 bytes and src/rt turns the structures into the kernel's. */
#pragma once
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <pcap/bpf.h>
#define BPF_ALIGNMENT sizeof(int)
#define BPF_WORDALIGN(x) (((x) + (BPF_ALIGNMENT - 1)) & ~(BPF_ALIGNMENT - 1))
struct bpf_stat { unsigned bs_recv, bs_drop; };
struct bpf_version { unsigned short bv_major, bv_minor; };
#ifndef BPF_MAJOR_VERSION
#define BPF_MAJOR_VERSION 1
#define BPF_MINOR_VERSION 1
#endif
#define BIOCGBLEN _IOR('B', 102, unsigned)
#define BIOCSBLEN _IOWR('B', 102, unsigned)
#define BIOCSETF _IOW('B', 103, struct bpf_program)
#define BIOCFLUSH _IO('B', 104)
#define BIOCPROMISC _IO('B', 105)
#define BIOCGDLT _IOR('B', 106, unsigned)
#define BIOCGETIF _IOR('B', 107, struct ifreq)
#define BIOCSETIF _IOW('B', 108, struct ifreq)
#define BIOCSRTIMEOUT _IOW('B', 109, struct timeval)
#define BIOCGRTIMEOUT _IOR('B', 110, struct timeval)
#define BIOCGSTATS _IOR('B', 111, struct bpf_stat)
#define BIOCIMMEDIATE _IOW('B', 112, unsigned)
#define BIOCVERSION _IOR('B', 113, struct bpf_version)
#define BIOCGRSIG _IOR('B', 114, unsigned)
#define BIOCSRSIG _IOW('B', 115, unsigned)
#define BIOCGHDRCMPLT _IOR('B', 116, unsigned)
#define BIOCSHDRCMPLT _IOW('B', 117, unsigned)
#define BIOCGSEESENT _IOR('B', 118, unsigned)
#define BIOCSSEESENT _IOW('B', 119, unsigned)
#define BIOCSDLT _IOW('B', 120, unsigned)
#define BIOCGDLTLIST _IOWR('B', 121, struct bpf_dltlist)
#define BIOCSETFNR _IOW('B', 126, struct bpf_program)
struct bpf_timeval32 { int tv_sec, tv_usec; };
struct bpf_hdr {
	struct bpf_timeval32 bh_tstamp;
	unsigned bh_caplen, bh_datalen;
	unsigned short bh_hdrlen;
};
struct bpf_dltlist {
	unsigned bfl_len;
	union { unsigned *bflu_list; unsigned bflu_pad[2]; } bfl_u;
};
#define bfl_list bfl_u.bflu_list

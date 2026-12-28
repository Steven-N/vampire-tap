/* cenv/include/sys/proc_info.h: written by hand for the 32-bit target of the port. Constants follow macOS. */
#pragma once
#include <sys/types.h>
#include <sys/param.h>
#include <netinet/in.h>
#define PROC_PIDLISTFDS 1
#define PROC_PIDFDSOCKETINFO 3
#define PROX_FDTYPE_SOCKET 2
#define PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN)
#define SOCKINFO_IN 1
#define SOCKINFO_TCP 2
#define INI_IPV4 1
#define INI_IPV6 2
struct proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; };
struct proc_fileinfo { uint32_t fi_openflags, fi_status; off_t fi_offset; int32_t fi_type; uint32_t fi_guardflags; };
struct vinfo_stat { uint32_t vst_dev; uint16_t vst_mode, vst_nlink; uint64_t vst_ino; uid_t vst_uid; gid_t vst_gid; int64_t vst_atime, vst_atimensec, vst_mtime, vst_mtimensec, vst_ctime, vst_ctimensec, vst_birthtime, vst_birthtimensec; off_t vst_size; int64_t vst_blocks; int32_t vst_blksize; uint32_t vst_flags, vst_gen, vst_rdev; int64_t vst_qspare[2]; };
struct in4in6_addr { u_int32_t i46a_pad32[3]; struct in_addr i46a_addr4; };
struct in_sockinfo { int insi_fport, insi_lport; uint64_t insi_gencnt; uint32_t insi_flags, insi_flow; uint8_t insi_vflag, insi_ip_ttl; uint32_t rfu_1;
	union { struct in4in6_addr ina_46; struct in6_addr ina_6; } insi_faddr; union { struct in4in6_addr ina_46; struct in6_addr ina_6; } insi_laddr;
	struct { u_char in4_tos; } insi_v4; struct { uint8_t in6_hlim; int in6_cksum; u_short in6_ifindex; short in6_hops; } insi_v6; };
struct tcp_sockinfo { struct in_sockinfo tcpsi_ini; int tcpsi_state, tcpsi_timer[4], tcpsi_mss; uint32_t tcpsi_flags, rfu_1; uint64_t tcpsi_tp; };
struct sockbuf_info { uint32_t sbi_cc, sbi_hiwat, sbi_mbcnt, sbi_mbmax, sbi_lowat; short sbi_flags, sbi_timeo; };
struct socket_info { struct vinfo_stat soi_stat; uint64_t soi_so, soi_pcb; int soi_type, soi_protocol, soi_family; short soi_options, soi_linger, soi_state, soi_qlen, soi_incqlen, soi_qlimit, soi_timeo; u_short soi_error; uint32_t soi_oobmark; struct sockbuf_info soi_rcv, soi_snd; int soi_kind; uint32_t rfu_1; union { struct in_sockinfo pri_in; struct tcp_sockinfo pri_tcp; char pri_other[528]; } soi_proto; };
struct socket_fdinfo { struct proc_fileinfo pfi; struct socket_info psi; };

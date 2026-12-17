/* SPDX-License-Identifier: (GPL-2.0-only OR MIT) */
/* Event layout shared between the BPF programs and the Rust agent. */
#ifndef SYSDROME_H
#define SYSDROME_H

#define COMM_LEN       16
#define FILENAME_LEN   256
#define INTERP_LEN     128
#define ARGV_LEN       1024
#define ANCESTORS_MAX  16
#define CONNS_MAX      4

#define F_ARGV_TRUNCATED      (1u << 0)
#define F_FILENAME_TRUNCATED  (1u << 1)

/* First field of every record in the ring buffer. */
#define EVENT_EXEC   1
#define EVENT_CRASH  2

#define DIR_UNKNOWN  0
#define DIR_IN       1
#define DIR_OUT      2

struct sock_info {              /* family == 0 means "empty slot"            */
	__u64 cookie;               /* 0 if the kernel has not assigned one      */
	__u64 ts_ns;                /* when recorded (boot clock); 0 for stdio   */
	__u32 netns_inum;
	__u16 family;               /* AF_INET | AF_INET6                        */
	__u8  proto;                /* IPPROTO_TCP | IPPROTO_UDP                 */
	__u8  dir;                  /* 0 unknown, 1 in (accept), 2 out (connect) */
	__u16 lport;                /* host byte order                           */
	__u16 rport;
	__u8  laddr[16];            /* IPv4 in the first 4 bytes                 */
	__u8  raddr[16];
	__u8  closed;               /* in an event: the connection had ended     */
	__u8  _pad[3];
};

/* Which slot a new connection takes is decided when it is recorded. */
struct conn_ring {
	struct sock_info c[CONNS_MAX];
};

struct ancestor {
	__u32 tgid;
	char  comm[COMM_LEN];
};

struct exec_event {
	__u32 type;                 /* EVENT_EXEC */
	__u32 _pad0;
	__u64 ts_ns;                /* boot clock */
	__u64 cgroup_id;
	__u64 exe_ino;
	__u32 exe_dev;
	__u32 exe_nlink;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 euid;
	__u32 gid;
	__u32 pidns_inum;
	__u32 flags;
	__u16 argv_len;
	__u8  n_ancestors;
	__u8  _pad;
	char  comm[COMM_LEN];
	char  caller_comm[COMM_LEN];    /* comm just before the exec; "" if unknown */
	struct ancestor  ancestors[ANCESTORS_MAX];
	struct sock_info stdio[3];      /* fd 0..2 where that is an inet socket */
	struct conn_ring conns;         /* recent connections of the lineage */
	char  filename[FILENAME_LEN];
	char  interp[INTERP_LEN];
	char  argv[ARGV_LEN];           /* NUL-separated, argv_len bytes valid */
};

/* A signal that will kill its own thread group unless something intervenes:
 * raised for a fault, or by the process against itself, with the default
 * action in force. Kept per thread group until the group exits. */
struct fault_info {
	__u64 ts_ns;                /* boot clock */
	__u64 addr;                 /* si_addr; meaningful for kernel-raised faults */
	__u64 pc;                   /* user instruction pointer; 0 if unknown */
	__u32 tid;
	__s32 sig;
	__s32 si_code;
	__u32 _pad;
};

/* A thread group that died of the signal recorded in `fault`. */
struct crash_event {
	__u32 type;                 /* EVENT_CRASH */
	__u32 tgid;
	__u64 cgroup_id;
	__u32 ppid;
	__u32 uid;
	__u32 euid;
	__u32 pidns_inum;
	__u8  core_dumped;
	__u8  n_ancestors;
	__u8  _pad[6];
	struct fault_info fault;
	char  comm[COMM_LEN];
	struct ancestor  ancestors[ANCESTORS_MAX];
	struct conn_ring conns;         /* recent connections of the lineage */
};

/* One open file of the agent itself, as the kernel identifies it: what
 * exec_event.exe_dev and exe_ino are compared with. */
struct file_ident {
	__u32 fd;
	__u32 dev;                  /* super_block.s_dev                         */
	__u64 ino;
};

#endif /* SYSDROME_H */

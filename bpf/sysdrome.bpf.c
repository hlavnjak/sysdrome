// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/* sysdrome kernel side: capture every successful exec as one exec_event, and
 * every process killed by a fault as one crash_event. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "sysdrome.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);   /* overridden by the loader */
} events SEC(".maps");

struct caller {
	char comm[COMM_LEN];
};

/* comm of a task as it entered exec, consumed when the exec succeeds. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct caller);
} caller SEC(".maps");

/* Events dropped because the ring buffer was full. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

/*
 * Recent connections per process, inherited by children at fork. This is
 * what lets an exec be traced back to a connection even when the socket
 * itself was closed (close-on-exec) or the process was reparented.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct conn_ring);
} conns SEC(".maps");

/*
 * TCP connections on record that have not ended, by socket cookie. Records
 * are copied at fork, so the state of a connection is kept here, once, and
 * not in them. LRU, so that a close that went unseen cannot fill the map for
 * good; a connection evicted from it reads as closed.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u8);
} open_conns SEC(".maps");

/*
 * The fault each thread group is about to die of, if any. Written when the
 * signal is raised, consumed when the group exits.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct fault_info);
} faults SEC(".maps");

/* Bit n set: a death by signal n is a crash. Set by the loader; 0 turns
 * crash detection off. */
const volatile __u64 crash_sigmask = 0;

#define AF_INET   2
#define AF_INET6  10
#define S_IFMT    0170000
#define S_IFSOCK  0140000

static __always_inline void count_lost(void)
{
	__u32 zero = 0;
	__u64 *cnt = bpf_map_lookup_elem(&lost, &zero);

	if (cnt)
		(*cnt)++;
}

/* Ancestry of p, nearest first, up to and including pid 1. Returns how many
 * entries of out[ANCESTORS_MAX] were written. */
static __always_inline __u8 fill_ancestors(struct ancestor *out, struct task_struct *p)
{
	struct task_struct *t = p;
	__u8 n = 0;
	int i;

	for (i = 0; i < ANCESTORS_MAX; i++) {
		struct task_struct *parent = BPF_CORE_READ(t, real_parent);
		__u32 tgid;

		if (!parent || parent == t)
			break;
		tgid = BPF_CORE_READ(parent, tgid);
		if (!tgid)
			break;
		out[i].tgid = tgid;
		BPF_CORE_READ_STR_INTO(&out[i].comm, parent, comm);
		n = i + 1;
		if (tgid == 1)
			break;
		t = parent;
	}
	return n;
}

/*
 * Describe an inet socket. Returns 0 if sk is not AF_INET/AF_INET6, in which
 * case *si is left untouched. cookie is supplied by the caller: the helper
 * that assigns one only accepts trusted pointers.
 */
static __always_inline int fill_sock(struct sock_info *si, struct sock *sk,
				     __u64 cookie, __u8 dir, __u64 ts_ns)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	if (family != AF_INET && family != AF_INET6)
		return 0;

	__builtin_memset(si, 0, sizeof(*si));
	si->cookie = cookie;
	si->ts_ns = ts_ns;
	si->family = family;
	si->proto = BPF_CORE_READ(sk, sk_protocol);
	si->dir = dir;
	si->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	si->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (bpf_core_field_exists(sk->__sk_common.skc_net.net))
		si->netns_inum = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);

	if (family == AF_INET) {
		BPF_CORE_READ_INTO(&si->laddr, sk, __sk_common.skc_rcv_saddr);
		BPF_CORE_READ_INTO(&si->raddr, sk, __sk_common.skc_daddr);
	} else {
		BPF_CORE_READ_INTO(&si->laddr, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&si->raddr, sk, __sk_common.skc_v6_daddr);
	}
	return 1;
}

/* Whether a connection on record has ended. Known for TCP only. The cookie
 * is copied to the stack: kernels before 6.2 do not take a pointer into ring
 * buffer memory as a map key. */
static __always_inline bool conn_closed(const struct sock_info *c)
{
	__u64 cookie = c->cookie;

	return c->proto == IPPROTO_TCP && !bpf_map_lookup_elem(&open_conns, &cookie);
}

/* Copy the connections on record for tgid into an event, saying of each
 * whether it has ended. */
static __always_inline void copy_conns(struct conn_ring *out, __u32 tgid)
{
	struct conn_ring *ring = bpf_map_lookup_elem(&conns, &tgid);
	int i;

	if (!ring) {
		__builtin_memset(out, 0, sizeof(*out));
		return;
	}
	__builtin_memcpy(out, ring, sizeof(*out));
	for (i = 0; i < CONNS_MAX; i++) {
		if (out->c[i].family && conn_closed(&out->c[i]))
			out->c[i].closed = 1;
	}
}

/* Remember sk as a connection of the current process. */
static __always_inline void record_conn(struct sock *sk, __u8 dir)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct sock_info si;
	struct conn_ring *ring;
	__u64 cookie, best = ~0ULL;
	__u32 slot = 0;
	int i;

	cookie = bpf_get_socket_cookie(sk);
	if (!fill_sock(&si, sk, cookie, dir, bpf_ktime_get_boot_ns()))
		return;

	if (si.proto == IPPROTO_TCP) {
		__u8 one = 1;

		bpf_map_update_elem(&open_conns, &cookie, &one, BPF_ANY);
		/* Reset before it got here (an accept that came too late):
		 * on_sock_state has run already and will not run again. */
		if (BPF_CORE_READ(sk, __sk_common.skc_state) == TCP_CLOSE)
			bpf_map_delete_elem(&open_conns, &cookie);
	}

	ring = bpf_map_lookup_elem(&conns, &tgid);
	if (!ring) {
		struct conn_ring fresh = {};

		bpf_map_update_elem(&conns, &tgid, &fresh, BPF_NOEXIST);
		ring = bpf_map_lookup_elem(&conns, &tgid);
		if (!ring)
			return;
	}

	/* A socket seen again (a re-connect) refreshes its slot. Otherwise
	 * the new connection takes a free slot, or displaces the oldest
	 * connection that has ended, or failing that the oldest. */
	for (i = 0; i < CONNS_MAX; i++) {
		struct sock_info *c = &ring->c[i];
		__u64 rank = 0;

		if (c->family) {
			if (c->cookie == cookie) {
				slot = i;
				break;
			}
			/* The boot clock stays far below bit 63. */
			rank = conn_closed(c) ? c->ts_ns : c->ts_ns | (1ULL << 63);
		}
		if (rank < best) {
			best = rank;
			slot = i;
		}
	}
	ring->c[slot & (CONNS_MAX - 1)] = si;
}

/* A TCP connection has ended. Runs wherever the state changes, which is
 * often not in the process that owns the socket. */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_sock_state, const struct sock *sk, int oldstate, int newstate)
{
	__u64 cookie;

	if (newstate != TCP_CLOSE || sk->sk_protocol != IPPROTO_TCP)
		return 0;
	/* Without a cookie the socket was never recorded. */
	cookie = sk->__sk_common.skc_cookie.counter;
	if (cookie)
		bpf_map_delete_elem(&open_conns, &cookie);
	return 0;
}

/* Inbound TCP: the accepted socket is attached to its file here, in the
 * context of the accepting process, on every accept path. */
SEC("fentry/security_sock_graft")
int BPF_PROG(on_accept, struct sock *sk, struct socket *parent)
{
	if (sk->__sk_common.skc_family != AF_INET && sk->__sk_common.skc_family != AF_INET6)
		return 0;
	if (sk->sk_protocol != IPPROTO_TCP)
		return 0;
	record_conn(sk, DIR_IN);
	return 0;
}

/* Outbound TCP: addresses and ports are final when the SYN is built. */
SEC("fentry/tcp_connect")
int BPF_PROG(on_tcp_connect, struct sock *sk)
{
	record_conn(sk, DIR_OUT);
	return 0;
}

/* Connected UDP. The peer is whoever the process chose to talk to, so the
 * direction is not known. */
SEC("fexit/ip4_datagram_connect")
int BPF_PROG(on_udp4_connect, struct sock *sk, void *uaddr, int addr_len, int ret)
{
	if (ret == 0 && sk->sk_protocol == IPPROTO_UDP)
		record_conn(sk, DIR_UNKNOWN);
	return 0;
}

SEC("fexit/ip6_datagram_connect")
int BPF_PROG(on_udp6_connect, struct sock *sk, void *uaddr, int addr_len, int ret)
{
	if (ret == 0 && sk->sk_protocol == IPPROTO_UDP)
		record_conn(sk, DIR_UNKNOWN);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid, ctgid = child->tgid;
	struct conn_ring *ring;

	if (child->pid != ctgid)        /* a new thread, not a new process */
		return 0;

	/* Whatever is stored under this pid belongs to a previous owner. */
	bpf_map_delete_elem(&faults, &ctgid);

	ring = bpf_map_lookup_elem(&conns, &ptgid);
	if (ring)
		bpf_map_update_elem(&conns, &ctgid, ring, BPF_ANY);
	else
		bpf_map_delete_elem(&conns, &ctgid);
	return 0;
}

static __always_inline bool crash_signal(int sig)
{
	return sig > 0 && sig < 64 && ((crash_sigmask >> sig) & 1);
}

/*
 * Runs in the sender's context. A signal counts as the start of a crash when
 * the process brings it on itself (a fault is raised by the kernel in the
 * faulting thread; abort() signals its own process) and nothing in userspace
 * will handle it. Runtimes that catch SIGSEGV as a matter of course (JVM,
 * Go) are thereby left out, and so is a signal sent by another process.
 */
SEC("tp_btf/signal_generate")
int BPF_PROG(on_signal, int sig, struct kernel_siginfo *info, struct task_struct *task,
	     int group, int result)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	struct fault_info f = {};
	struct sighand_struct *sighand;
	struct pt_regs *regs;
	void *handler = NULL;
	__u64 off;

	if (!crash_signal(sig))
		return 0;
	if (BPF_CORE_READ(task, tgid) != tgid)
		return 0;

	/* The disposition is final here: for a forced signal the kernel has
	 * already reset a blocked or ignored one to the default. */
	sighand = BPF_CORE_READ(task, sighand);
	off = bpf_core_field_offset(struct sighand_struct, action) +
	      (__u64)(sig - 1) * bpf_core_type_size(struct k_sigaction) +
	      bpf_core_field_offset(struct k_sigaction, sa.sa_handler);
	if (!sighand ||
	    bpf_probe_read_kernel(&handler, sizeof(handler), (void *)sighand + off) < 0 ||
	    handler != NULL /* SIG_DFL */) {
		bpf_map_delete_elem(&faults, &tgid);
		return 0;
	}

	f.ts_ns = bpf_ktime_get_boot_ns();
	f.tid = (__u32)id;
	f.sig = sig;
	/* info is NULL or a small integer, not a pointer, for some
	 * kernel-internal signals; the reads then fail and leave zeroes. */
	if (info) {
		f.si_code = BPF_CORE_READ(info, si_code);
		if (f.si_code > 0)
			f.addr = (__u64)BPF_CORE_READ(info, _sifields._sigfault._addr);
	}
	regs = (struct pt_regs *)bpf_task_pt_regs(bpf_get_current_task_btf());
	if (regs)
		f.pc = PT_REGS_IP_CORE(regs);

	bpf_map_update_elem(&faults, &tgid, &f, BPF_ANY);
	return 0;
}

/* Called for every exiting thread. Reports the group's death once, from
 * whichever thread gets here first. */
static __always_inline void report_crash(struct task_struct *p, __u32 tgid)
{
	int code = BPF_CORE_READ(p, signal, group_exit_code);
	struct fault_info *found, f;
	struct crash_event *e;

	/* On older kernels (v5.15 is one) a single-threaded process that dumps
	 * no core (it is not dumpable, say) never gets a group exit code; its
	 * own is the same thing, and is set by the time this runs. */
	if (!code)
		code = BPF_CORE_READ(p, exit_code);
	if (!crash_signal(code & 0x7f))
		return;
	found = bpf_map_lookup_elem(&faults, &tgid);
	if (!found)
		return;
	f = *found;
	if (f.sig != (code & 0x7f))
		return;
	/* Only one thread wins the delete. */
	if (bpf_map_delete_elem(&faults, &tgid))
		return;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost();
		return;
	}
	e->type = EVENT_CRASH;
	e->tgid = tgid;
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->uid = BPF_CORE_READ(p, cred, uid.val);
	e->euid = BPF_CORE_READ(p, cred, euid.val);
	e->pidns_inum = BPF_CORE_READ(p, nsproxy, pid_ns_for_children, ns.inum);
	e->core_dumped = (code & 0x80) != 0;
	__builtin_memset(e->_pad, 0, sizeof(e->_pad));
	e->fault = f;
	/* The group's name is its leader's; a worker thread may have its own. */
	BPF_CORE_READ_STR_INTO(&e->comm, p, group_leader, comm);
	e->n_ancestors = fill_ancestors(e->ancestors, p);
	/* The sockets of the dying process are still open here. */
	copy_conns(&e->conns, tgid);
	bpf_ringbuf_submit(e, 0);
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	__u32 tgid = p->tgid;

	if (crash_sigmask)
		report_crash(p, tgid);
	if (p->pid == tgid) {
		bpf_map_delete_elem(&conns, &tgid);
		bpf_map_delete_elem(&faults, &tgid);
	}
	return 0;
}

/* Keep the event type in the object's BTF so the skeleton exports it. */
struct exec_event *unused_exec_event __attribute__((unused));
struct crash_event *unused_crash_event __attribute__((unused));
struct file_ident *unused_file_ident __attribute__((unused));

/*
 * Runs in the exec'ing task before the old image is torn down, so comm is
 * still the caller's name. It may run more than once per exec (interpreter
 * resolution); every run stores the same value.
 */
SEC("fentry/security_bprm_check")
int BPF_PROG(on_bprm_check, struct linux_binprm *bprm)
{
	struct caller *c;

	c = bpf_task_storage_get(&caller, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (c)
		bpf_get_current_comm(c->comm, sizeof(c->comm));
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	struct exec_event *e;
	struct caller *c;
	struct file **fds;
	unsigned long arg_start, arg_end;
	__u32 max_fds;
	__u32 len, flags = 0;
	long n;
	int i;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_lost();
		return 0;
	}

	/* Ring buffer memory is not zeroed: every field is written below. */
	e->type = EVENT_EXEC;
	e->_pad0 = 0;
	e->ts_ns = bpf_ktime_get_boot_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->tgid = BPF_CORE_READ(p, tgid);
	e->ppid = BPF_CORE_READ(p, real_parent, tgid);
	e->uid = BPF_CORE_READ(p, cred, uid.val);
	e->euid = BPF_CORE_READ(p, cred, euid.val);
	e->gid = BPF_CORE_READ(p, cred, gid.val);
	e->pidns_inum = BPF_CORE_READ(p, nsproxy, pid_ns_for_children, ns.inum);
	e->_pad = 0;

	BPF_CORE_READ_STR_INTO(&e->comm, p, comm);

	c = bpf_task_storage_get(&caller, p, 0, 0);
	if (c)
		__builtin_memcpy(e->caller_comm, c->comm, COMM_LEN);
	else
		__builtin_memset(e->caller_comm, 0, COMM_LEN);

	/* Executable. filename is the path as given to exec; interp differs
	 * from it for #! scripts. */
	e->exe_ino = BPF_CORE_READ(bprm, file, f_inode, i_ino);
	e->exe_dev = BPF_CORE_READ(bprm, file, f_inode, i_sb, s_dev);
	e->exe_nlink = BPF_CORE_READ(bprm, file, f_inode, i_nlink);

	n = bpf_probe_read_kernel_str(e->filename, sizeof(e->filename),
				      BPF_CORE_READ(bprm, filename));
	if (n < 0)
		e->filename[0] = 0;
	else if (n == sizeof(e->filename))
		flags |= F_FILENAME_TRUNCATED;

	n = bpf_probe_read_kernel_str(e->interp, sizeof(e->interp),
				      BPF_CORE_READ(bprm, interp));
	if (n < 0)
		e->interp[0] = 0;

	/* argv is read from the new image, where the kernel itself put it. */
	arg_start = BPF_CORE_READ(p, mm, arg_start);
	arg_end = BPF_CORE_READ(p, mm, arg_end);
	len = 0;
	if (arg_end > arg_start) {
		unsigned long full = arg_end - arg_start;

		if (full > ARGV_LEN) {
			full = ARGV_LEN;
			flags |= F_ARGV_TRUNCATED;
		}
		len = full;
	}
	if (len > ARGV_LEN)     /* restates the bound for the verifier */
		len = ARGV_LEN;
	if (len && bpf_probe_read_user(e->argv, len, (void *)arg_start) < 0)
		len = 0;
	e->argv_len = len;

	e->n_ancestors = fill_ancestors(e->ancestors, p);

	/* stdin/stdout/stderr that are inet sockets. The exec has already
	 * closed close-on-exec descriptors, so this is what the new program
	 * really starts with. */
	__builtin_memset(e->stdio, 0, sizeof(e->stdio));
	fds = BPF_CORE_READ(p, files, fdt, fd);
	max_fds = BPF_CORE_READ(p, files, fdt, max_fds);
	for (i = 0; i < 3; i++) {
		struct file *f = NULL;
		struct socket *sock;
		struct sock *sk;

		if (!fds || i >= max_fds)
			break;
		if (bpf_probe_read_kernel(&f, sizeof(f), fds + i) < 0 || !f)
			continue;
		if ((BPF_CORE_READ(f, f_inode, i_mode) & S_IFMT) != S_IFSOCK)
			continue;
		/* For a socket file, private_data is its struct socket. */
		sock = BPF_CORE_READ(f, private_data);
		if (!sock)
			continue;
		sk = BPF_CORE_READ(sock, sk);
		if (!sk)
			continue;
		/* Not a trusted pointer here, so the cookie is read as it is:
		 * 0 if nothing has asked the kernel for one yet. */
		fill_sock(&e->stdio[i], sk,
			  BPF_CORE_READ(sk, __sk_common.skc_cookie.counter), DIR_UNKNOWN, 0);
	}

	copy_conns(&e->conns, e->tgid);

	e->flags = flags;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * Lists the files the reading process has open, with the same identity an
 * exec of each would be reported with. stat() cannot stand in for this: on
 * overlayfs and btrfs it returns device numbers the kernel uses nowhere else.
 */
SEC("iter/task_file")
int file_ident(struct bpf_iter__task_file *ctx)
{
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	struct file_ident id = {};

	if (!task || !file)
		return 0;
	if (task->tgid != (bpf_get_current_pid_tgid() >> 32))
		return 0;

	id.fd = ctx->fd;
	id.dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
	id.ino = BPF_CORE_READ(file, f_inode, i_ino);
	bpf_seq_write(ctx->meta->seq, &id, sizeof(id));
	return 0;
}

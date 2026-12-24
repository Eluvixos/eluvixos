//go:build ignore
// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/*
 * Axonwall In-Kernel BPF-LSM Preventive Guard, Live CVE Mitigation &
 * Linux 6.9+ BPF Token (BPF_TOKEN_CREATE) Ring-0 Delegation Mediator.
 *
 * Integrates Cloudflare BPF-LSM architecture + Linux 6.9+ BPF Token Delegation:
 *   1. SEC("lsm/socket_bind") — Copy Fail (CVE-2026-31431) mitigation blocking
 *      untrusted AF_ALG "aead" socket binds (algif_aead page-cache LPE) while
 *      leaving hashes/skciphers untouched.
 *   2. SEC("lsm/bpf") — Restricts sys_bpf(BPF_PROG_LOAD) to executables whose
 *      (s_dev, i_ino) pair is registered in the host allowlist map, OR to
 *      unprivileged User-Namespaced (CLONE_NEWUSER, user_ns->level > 0)
 *      containers presenting a valid delegated BPF_TOKEN (prog_token_fd > 0)
 *      strictly limited to safe networking program types (XDP, TC, socket_filter,
 *      cgroup_skb) while unconditionally blocking Ring-0 memory/tracing program
 *      types (kprobe, tracepoint, raw_tracepoint, perf_event, tracing, lsm, ext).
 *   3. SEC("lsm/uring_sqpoll") — Blocks zero-syscall io_uring IORING_SETUP_SQPOLL
 *      busy-poll kernel thread creation (Curing / RingReaper rootkits).
 *   4. SEC("lsm/bpf_token_create") — Inspects struct bpf_token bitmasks via CO-RE
 *      when BPF_TOKEN_CREATE is invoked on a delegated bpffs superblock; blocks
 *      token creation (-EPERM) if any kernel-RAM-reading tracing/LSM program bit
 *      was delegated or if minted outside a non-root user namespace.
 *   5. SEC("lsm/bpf_token_cmd") — Mediates and audits token-authorized bpf()
 *      commands across LXC & K3s multi-tenant user namespaces.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

#define EPERM 1
#define AF_ALG 38
#define COMM_LEN 16
#define SALG_TYPE_LEN 14
#define SALG_NAME_LEN 64

#define ALLOW_FLAG_BPF_LOAD    (1U << 0)
#define ALLOW_FLAG_AF_ALG_AEAD (1U << 1)
/* Exemption applies regardless of uid (axonwalld itself only). */
#define ALLOW_FLAG_ANY_UID     (1U << 2)

#define HOOK_ID_SOCKET_BIND_AEAD    1
#define HOOK_ID_BPF_PROG_LOAD       2
#define HOOK_ID_URING_SQPOLL        3
#define HOOK_ID_BPF_TOKEN_DELEGATED 4
#define HOOK_ID_BPF_TOKEN_BLOCKED   5

#define POLICY_IDX_ENFORCE_BPF_LOAD      0
#define POLICY_IDX_ENFORCE_URING_SQPOLL  1
#define POLICY_IDX_ENFORCE_COPYFAIL      2
#define POLICY_IDX_ALLOW_BPF_TOKENS      3
#define POLICY_IDX_AUDIT_BPF_TOKENS      4
#define POLICY_IDX_TOKEN_SAFE_PROGS_LO   5
#define POLICY_IDX_TOKEN_SAFE_PROGS_HI   6
/* Written last by userspace after all policy values verify. */
#define POLICY_IDX_CONFIGURED            7

/*
 * Safe networking BPF program types permitted for delegated UserNS BPF_TOKEN
 * containers (zero arbitrary kernel memory read helpers; aligned 1:1 with
 * kernelSafeBpfProgBits in engine/bpf_token.go):
 *   - BPF_PROG_TYPE_SOCKET_FILTER (1)
 *   - BPF_PROG_TYPE_SCHED_CLS (3)
 *   - BPF_PROG_TYPE_SCHED_ACT (4)
 *   - BPF_PROG_TYPE_XDP (6)
 *   - BPF_PROG_TYPE_CGROUP_SKB (8)
 *   - BPF_PROG_TYPE_CGROUP_SOCK (9)
 *   - BPF_PROG_TYPE_LWT_IN..LWT_XMIT (10..12)
 *   - BPF_PROG_TYPE_SOCK_OPS (13)
 *   - BPF_PROG_TYPE_SK_SKB (14)
 *   - BPF_PROG_TYPE_CGROUP_DEVICE (15)
 *   - BPF_PROG_TYPE_SK_MSG (17)
 *   - BPF_PROG_TYPE_CGROUP_SOCK_ADDR (18)
 *   - BPF_PROG_TYPE_LWT_SEG6LOCAL (19)
 *   - BPF_PROG_TYPE_SK_REUSEPORT (21)
 *   - BPF_PROG_TYPE_FLOW_DISSECTOR (22)
 *   - BPF_PROG_TYPE_CGROUP_SYSCTL (23)
 *   - BPF_PROG_TYPE_CGROUP_SOCKOPT (25)
 *   - BPF_PROG_TYPE_SK_LOOKUP (30)
 *   - BPF_PROG_TYPE_NETFILTER (32)
 */
#define DEFAULT_SAFE_TOKEN_PROG_MASK ( \
	(1ULL << BPF_PROG_TYPE_SOCKET_FILTER) | \
	(1ULL << BPF_PROG_TYPE_SCHED_CLS) | \
	(1ULL << BPF_PROG_TYPE_SCHED_ACT) | \
	(1ULL << BPF_PROG_TYPE_XDP) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_SKB) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_SOCK) | \
	(1ULL << BPF_PROG_TYPE_LWT_IN) | \
	(1ULL << BPF_PROG_TYPE_LWT_OUT) | \
	(1ULL << BPF_PROG_TYPE_LWT_XMIT) | \
	(1ULL << BPF_PROG_TYPE_SOCK_OPS) | \
	(1ULL << BPF_PROG_TYPE_SK_SKB) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_DEVICE) | \
	(1ULL << BPF_PROG_TYPE_SK_MSG) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_SOCK_ADDR) | \
	(1ULL << BPF_PROG_TYPE_LWT_SEG6LOCAL) | \
	(1ULL << BPF_PROG_TYPE_SK_REUSEPORT) | \
	(1ULL << BPF_PROG_TYPE_FLOW_DISSECTOR) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_SYSCTL) | \
	(1ULL << BPF_PROG_TYPE_CGROUP_SOCKOPT) | \
	(1ULL << 30) | \
	(1ULL << 32) \
)

/*
 * Safe networking BPF_TOKEN bitmasks for allowed_cmds, allowed_maps, and
 * allowed_attachs (aligned 1:1 with engine/bpf_token.go). Rejects host-global
 * introspection cmds (PROG_GET_NEXT_ID, TASK_FD_QUERY, ITER_CREATE), tracing
 * maps (PERF_EVENT_ARRAY, STACK_TRACE, STRUCT_OPS, ARENA), and tracing/LSM
 * attach types (fentry, fexit, kprobe_multi, lsm_mac, struct_ops, uprobe).
 */
#define SAFE_TOKEN_CMD_MASK ( \
	(1ULL << 0)  | /* map_create */ \
	(1ULL << 1)  | /* map_lookup_elem */ \
	(1ULL << 2)  | /* map_update_elem */ \
	(1ULL << 3)  | /* map_delete_elem */ \
	(1ULL << 4)  | /* map_get_next_key */ \
	(1ULL << 5)  | /* prog_load */ \
	(1ULL << 6)  | /* obj_pin */ \
	(1ULL << 7)  | /* obj_get */ \
	(1ULL << 8)  | /* prog_attach */ \
	(1ULL << 9)  | /* prog_detach */ \
	(1ULL << 10) | /* prog_test_run */ \
	(1ULL << 18) | /* btf_load */ \
	(1ULL << 21) | /* map_lookup_and_delete_elem */ \
	(1ULL << 22) | /* map_freeze */ \
	(1ULL << 24) | /* map_lookup_batch */ \
	(1ULL << 25) | /* map_lookup_and_delete_batch */ \
	(1ULL << 26) | /* map_update_batch */ \
	(1ULL << 27) | /* map_delete_batch */ \
	(1ULL << 28) | /* link_create */ \
	(1ULL << 29) | /* link_update */ \
	(1ULL << 34) | /* link_detach */ \
	(1ULL << 35) | /* prog_bind_map */ \
	(1ULL << 36)   /* token_create */ \
)

#define SAFE_TOKEN_MAP_MASK ( \
	(1ULL << 1)  | /* hash */ \
	(1ULL << 2)  | /* array */ \
	(1ULL << 3)  | /* prog_array */ \
	(1ULL << 5)  | /* percpu_hash */ \
	(1ULL << 6)  | /* percpu_array */ \
	(1ULL << 8)  | /* cgroup_array */ \
	(1ULL << 9)  | /* lru_hash */ \
	(1ULL << 10) | /* lru_percpu_hash */ \
	(1ULL << 11) | /* lpm_trie */ \
	(1ULL << 12) | /* array_of_maps */ \
	(1ULL << 13) | /* hash_of_maps */ \
	(1ULL << 14) | /* devmap */ \
	(1ULL << 15) | /* sockmap */ \
	(1ULL << 16) | /* cpumap */ \
	(1ULL << 17) | /* xskmap */ \
	(1ULL << 18) | /* sockhash */ \
	(1ULL << 19) | /* cgroup_storage */ \
	(1ULL << 22) | /* queue */ \
	(1ULL << 23) | /* stack */ \
	(1ULL << 24) | /* sk_storage */ \
	(1ULL << 25) | /* devmap_hash */ \
	(1ULL << 27) | /* ringbuf */ \
	(1ULL << 28) | /* inode_storage */ \
	(1ULL << 29) | /* task_storage */ \
	(1ULL << 30) | /* bloom_filter */ \
	(1ULL << 31) | /* user_ringbuf */ \
	(1ULL << 32)   /* cgrp_storage */ \
)

#define SAFE_TOKEN_ATTACH_MASK ( \
	(1ULL << 0)  | /* cgroup_inet_ingress */ \
	(1ULL << 1)  | /* cgroup_inet_egress */ \
	(1ULL << 2)  | /* cgroup_inet_sock_create */ \
	(1ULL << 3)  | /* cgroup_sock_ops */ \
	(1ULL << 4)  | /* sk_skb_stream_parser */ \
	(1ULL << 5)  | /* sk_skb_stream_verdict */ \
	(1ULL << 6)  | /* cgroup_device */ \
	(1ULL << 7)  | /* sk_msg_verdict */ \
	(1ULL << 8)  | /* cgroup_inet4_bind */ \
	(1ULL << 9)  | /* cgroup_inet6_bind */ \
	(1ULL << 10) | /* cgroup_inet4_connect */ \
	(1ULL << 11) | /* cgroup_inet6_connect */ \
	(1ULL << 12) | /* cgroup_inet4_post_bind */ \
	(1ULL << 13) | /* cgroup_inet6_post_bind */ \
	(1ULL << 14) | /* cgroup_udp4_sendmsg */ \
	(1ULL << 15) | /* cgroup_udp6_sendmsg */ \
	(1ULL << 17) | /* flow_dissector */ \
	(1ULL << 18) | /* cgroup_sysctl */ \
	(1ULL << 19) | /* cgroup_udp4_recvmsg */ \
	(1ULL << 20) | /* cgroup_udp6_recvmsg */ \
	(1ULL << 21) | /* cgroup_getsockopt */ \
	(1ULL << 22) | /* cgroup_setsockopt */ \
	(1ULL << 34) | /* cgroup_inet_sock_release */ \
	(1ULL << 36) | /* sk_lookup */ \
	(1ULL << 37) | /* xdp */ \
	(1ULL << 45) | /* netfilter */ \
	(1ULL << 46) | /* tcx_ingress */ \
	(1ULL << 47)   /* tcx_egress */ \
)

/*
 * Ring-0 tracing, introspection & kernel-modification program types that expose
 * bpf_probe_read_kernel(), fentry/kprobe arbitrary symbol attachment, or LSM
 * policy tampering. Strictly forbidden inside delegated container BPF tokens!
 */
#define FORBIDDEN_RING0_TOKEN_PROG_MASK ( \
	(1ULL << BPF_PROG_TYPE_KPROBE) | \
	(1ULL << BPF_PROG_TYPE_TRACEPOINT) | \
	(1ULL << BPF_PROG_TYPE_PERF_EVENT) | \
	(1ULL << BPF_PROG_TYPE_RAW_TRACEPOINT) | \
	(1ULL << BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE) | \
	(1ULL << BPF_PROG_TYPE_TRACING) | \
	(1ULL << BPF_PROG_TYPE_STRUCT_OPS) | \
	(1ULL << BPF_PROG_TYPE_EXT) | \
	(1ULL << BPF_PROG_TYPE_LSM) | \
	(1ULL << BPF_PROG_TYPE_SYSCALL) \
)

/* Minimal CO-RE kernel structures for BTF relocation */
struct super_block {
	unsigned int s_dev;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

struct user_namespace {
	int level;
} __attribute__((preserve_access_index));

struct cred {
	struct user_namespace *user_ns;
} __attribute__((preserve_access_index));

struct task_struct {
	struct mm_struct *mm;
	const struct cred *cred;
} __attribute__((preserve_access_index));

struct bpf_token {
	struct user_namespace *userns;
	__u64 allowed_cmds;
	__u64 allowed_maps;
	__u64 allowed_progs;
	__u64 allowed_attachs;
} __attribute__((preserve_access_index));

struct path;

struct sockaddr {
	unsigned short sa_family;
} __attribute__((preserve_access_index));

struct socket {
	void *sk;
} __attribute__((preserve_access_index));

/* Kernel struct sockaddr_alg layout passed to bind(2) for AF_ALG sockets */
struct alg_addr {
	__u16 family;
	char type[SALG_TYPE_LEN];
	__u32 feat;
	__u32 mask;
	char name[SALG_NAME_LEN];
};

/* Unspoofable executable identity: kernel super_block s_dev + inode i_ino */
struct lsm_exe_id {
	__u64 dev;
	__u64 ino;
};

/* Structured ring-buffer event emitted to axonwalld on policy denial or token audit */
struct lsm_event {
	__u32 pid;
	__u32 uid;
	__u32 hook_id;
	__u32 blocked;
	__u64 dev;
	__u64 ino;
	char comm[COMM_LEN];
	char detail[SALG_NAME_LEN];
};

const struct lsm_event *unused_lsm_event __attribute__((unused));

static const char aead_type[] = "aead";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, struct lsm_exe_id);
	__type(value, __u8);
} allowlist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u32);
} policy_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} events SEC(".maps");

static __always_inline void read_current_exe_id(struct lsm_exe_id *id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();

	id->ino = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
	id->dev = BPF_CORE_READ(task, mm, exe_file, f_inode, i_sb, s_dev);
}

static __always_inline int read_current_userns_level(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	return BPF_CORE_READ(task, cred, user_ns, level);
}

static __always_inline int current_exe_has_flag(__u8 required_flag, struct lsm_exe_id *out_id)
{
	read_current_exe_id(out_id);
	__u8 *flags = bpf_map_lookup_elem(&allowlist, out_id);
	if (!flags)
		return 0;
	if ((*flags & required_flag) == 0)
		return 0;
	/* Hunt S3-5: the exemption is (dev,ino) AND uid. Without the
	 * uid check any local user executing a world-executable
	 * allowlisted binary (tc, bpftool) inherited BPF_PROG_LOAD.
	 * Only axonwalld's own entry carries ALLOW_FLAG_ANY_UID. */
	if ((*flags & ALLOW_FLAG_ANY_UID) == 0 &&
	    (__u32)bpf_get_current_uid_gid() != 0)
		return 0;
	return 1;
}

static __always_inline int policy_configured(void)
{
	__u32 idx = POLICY_IDX_CONFIGURED;
	__u32 *val = bpf_map_lookup_elem(&policy_config, &idx);
	return val && *val != 0;
}

static __always_inline int is_policy_enabled(__u32 policy_idx, int default_val)
{
	/* Hunt S3-3: the ARRAY map zero-initializes, so an unwritten
	 * policy reads as 0. Until userspace marks the policy
	 * configured (after verifying every write), fail closed with
	 * the caller's default instead of trusting the zero. */
	if (!policy_configured())
		return default_val;
	__u32 *val = bpf_map_lookup_elem(&policy_config, &policy_idx);
	if (!val)
		return default_val;
	return *val != 0;
}

static __always_inline __u64 get_safe_token_prog_mask(void)
{
	__u32 idx_lo = POLICY_IDX_TOKEN_SAFE_PROGS_LO;
	__u32 idx_hi = POLICY_IDX_TOKEN_SAFE_PROGS_HI;
	__u32 *custom_lo = bpf_map_lookup_elem(&policy_config, &idx_lo);
	__u32 *custom_hi = bpf_map_lookup_elem(&policy_config, &idx_hi);
	__u64 lo = custom_lo ? (__u64)(*custom_lo) : 0;
	__u64 hi = custom_hi ? (__u64)(*custom_hi) : 0;
	__u64 custom = (hi << 32) | lo;
	/* Hunt S3-4: once configured, mask 0 means the operator
	 * delegated no prog types — it must not widen to the full
	 * default set. The default applies only pre-configuration. */
	if (!policy_configured())
		return DEFAULT_SAFE_TOKEN_PROG_MASK;
	return custom & DEFAULT_SAFE_TOKEN_PROG_MASK & ~FORBIDDEN_RING0_TOKEN_PROG_MASK;
}

static __always_inline int validate_bpf_token_masks(const struct bpf_token *token)
{
	if (!token)
		return -1;

	__u64 allowed_progs = BPF_CORE_READ(token, allowed_progs);
	__u64 allowed_cmds = BPF_CORE_READ(token, allowed_cmds);
	__u64 allowed_maps = BPF_CORE_READ(token, allowed_maps);
	__u64 allowed_attachs = BPF_CORE_READ(token, allowed_attachs);
	int ns_level = BPF_CORE_READ(token, userns, level);

	if (ns_level <= 0)
		return -1;

	__u64 safe_progs = get_safe_token_prog_mask();
	if ((allowed_progs & FORBIDDEN_RING0_TOKEN_PROG_MASK) != 0 ||
	    (allowed_progs & ~safe_progs) != 0)
		return -2;

	if ((allowed_cmds & ~SAFE_TOKEN_CMD_MASK) != 0 ||
	    (allowed_maps & ~SAFE_TOKEN_MAP_MASK) != 0 ||
	    (allowed_attachs & ~SAFE_TOKEN_ATTACH_MASK) != 0)
		return -3;

	return 0;
}

static __always_inline void emit_lsm_event(__u32 hook_id, __u32 blocked,
					   const struct lsm_exe_id *id,
					   const char *detail_str, int copy_detail)
{
	struct lsm_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;

	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->hook_id = hook_id;
	e->blocked = blocked;
	e->dev = id->dev;
	e->ino = id->ino;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memset(e->detail, 0, sizeof(e->detail));
	if (copy_detail && detail_str) {
		__builtin_memcpy(e->detail, detail_str, sizeof(e->detail));
		e->detail[sizeof(e->detail) - 1] = '\0';
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline long clamp_lsm_ret(int ret)
{
	long r = (long)ret;
	barrier_var(r);
	if (r > -1)
		return -EPERM;
	barrier_var(r);
	if (r < -4095)
		return -EPERM;
	return r;
}

/*
 * 1. Copy Fail (CVE-2026-31431) Mitigation:
 * Blocks bind(2) on AF_ALG sockets when alg.type == "aead" unless the
 * calling binary's (s_dev, i_ino) is allowlisted.
 */
SEC("lsm/socket_bind")
long BPF_PROG(copyfail_guard, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	struct alg_addr alg = {};
	struct lsm_exe_id id = {};

	if (ret != 0)
		return clamp_lsm_ret(ret);

	if (!address || addrlen < 24)
		return 0;
	/* Hunt S3 suspected: addrlen == 24 (header only, empty name)
	 * still identifies an AF_ALG aead bind and must be checked;
	 * the old < 25 gate waved it through. */

	/* Read fixed 24-byte sockaddr_alg header (family, type, feat, mask) */
	if (bpf_probe_read_kernel(&alg, 24, address) < 0)
		return 0;

	if (alg.family != AF_ALG)
		return 0;

	if (bpf_strncmp(alg.type, sizeof(alg.type), aead_type) != 0)
		return 0;

	if (current_exe_has_flag(ALLOW_FLAG_AF_ALG_AEAD, &id))
		return 0;

	__u32 name_len = (__u32)(addrlen - 24);
	if (name_len > SALG_NAME_LEN - 1)
		name_len = SALG_NAME_LEN - 1;
	barrier_var(name_len);
	if (name_len > 0 && name_len < SALG_NAME_LEN)
		bpf_probe_read_kernel(alg.name, name_len, (const char *)address + 24);
	alg.name[SALG_NAME_LEN - 1] = '\0';

	int enforce = is_policy_enabled(POLICY_IDX_ENFORCE_COPYFAIL, 1);
	emit_lsm_event(HOOK_ID_SOCKET_BIND_AEAD, enforce ? 1 : 0, &id, alg.name, 1);

	barrier_var(enforce);
	if (enforce)
		return -EPERM;
	return 0;
}

/*
 * 2. BPF_PROG_LOAD Lockdown + Linux 6.9+ Delegated BPF_TOKEN Mediation:
 * Permits host (s_dev, i_ino) allowlisted loaders (axonwalld, bpftool) AND
 * unprivileged User-Namespaced containers (user_ns->level > 0) holding a
 * delegated BPF_TOKEN (prog_flags & BPF_F_TOKEN_FD && prog_token_fd > 0) for
 * safe networking program types.
 * Strictly blocks Ring-0 tracing/rootkit program types regardless of token.
 */
SEC("lsm/bpf")
long BPF_PROG(restrict_bpf_load, int cmd, union bpf_attr *attr, unsigned int size, int ret)
{
	struct lsm_exe_id id = {};

	if (ret != 0)
		return clamp_lsm_ret(ret);

	if (cmd != BPF_PROG_LOAD)
		return 0;

	if (current_exe_has_flag(ALLOW_FLAG_BPF_LOAD, &id))
		return 0;

	/* Inspect prog_type, prog_flags, and prog_token_fd for Linux 6.9+ BPF_TOKEN delegation */
	__u32 prog_type = 0;
	__u32 prog_flags = 0;
	__s32 prog_token_fd = 0;
	if (attr) {
		if (size >= sizeof(prog_type))
			bpf_probe_read_kernel(&prog_type, sizeof(prog_type), attr);
		if (size >= __builtin_offsetof(union bpf_attr, prog_flags) + sizeof(__u32)) {
			bpf_probe_read_kernel(
				&prog_flags,
				sizeof(prog_flags),
				(const char *)attr + __builtin_offsetof(union bpf_attr, prog_flags)
			);
		}
		if (size >= __builtin_offsetof(union bpf_attr, prog_token_fd) + sizeof(__s32)) {
			bpf_probe_read_kernel(
				&prog_token_fd,
				sizeof(prog_token_fd),
				(const char *)attr + __builtin_offsetof(union bpf_attr, prog_token_fd)
			);
		}
	}

	if ((prog_flags & BPF_F_TOKEN_FD) != 0 && prog_token_fd > 0 && is_policy_enabled(POLICY_IDX_ALLOW_BPF_TOKENS, 0)) {
		int userns_level = read_current_userns_level();
		__u64 prog_bit = (prog_type < 64) ? (1ULL << prog_type) : 0;
		__u64 safe_mask = get_safe_token_prog_mask();

		if (userns_level > 0 && prog_bit != 0 &&
		    (prog_bit & FORBIDDEN_RING0_TOKEN_PROG_MASK) == 0 &&
		    (prog_bit & safe_mask) != 0) {
			if (is_policy_enabled(POLICY_IDX_AUDIT_BPF_TOKENS, 1)) {
				const char ok_detail[SALG_NAME_LEN] = "BPF_TOKEN_DELEGATED_NET_PROG";
				emit_lsm_event(HOOK_ID_BPF_TOKEN_DELEGATED, 0, &id, ok_detail, 1);
			}
			return 0;
		}

		const char tok_deny[SALG_NAME_LEN] = "BPF_TOKEN_FORBIDDEN_RING0_PROG";
		int enforce_tok = is_policy_enabled(POLICY_IDX_ENFORCE_BPF_LOAD, 1);
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, enforce_tok ? 1 : 0, &id, tok_deny, 1);
		barrier_var(enforce_tok);
		if (enforce_tok)
			return -EPERM;
		return 0;
	}

	const char detail[SALG_NAME_LEN] = "BPF_PROG_LOAD";
	int enforce = is_policy_enabled(POLICY_IDX_ENFORCE_BPF_LOAD, 1);
	emit_lsm_event(HOOK_ID_BPF_PROG_LOAD, enforce ? 1 : 0, &id, detail, 1);

	barrier_var(enforce);
	if (enforce)
		return -EPERM;
	return 0;
}

/*
 * 3. Syscall-less io_uring SQPOLL Rootkit Mitigation (Curing / RingReaper):
 * Blocks creation of IORING_SETUP_SQPOLL kernel busy-polling threads.
 */
SEC("lsm/uring_sqpoll")
long BPF_PROG(block_uring_sqpoll, int ret)
{
	struct lsm_exe_id id = {};
	const char detail[SALG_NAME_LEN] = "IORING_SETUP_SQPOLL";

	if (ret != 0)
		return clamp_lsm_ret(ret);

	read_current_exe_id(&id);
	int enforce = is_policy_enabled(POLICY_IDX_ENFORCE_URING_SQPOLL, 1);
	emit_lsm_event(HOOK_ID_URING_SQPOLL, enforce ? 1 : 0, &id, detail, 1);

	barrier_var(enforce);
	if (enforce)
		return -EPERM;
	return 0;
}

/*
 * 4. Linux 6.9+ BPF_TOKEN_CREATE Superblock Bitmask Guard:
 * Inspects token->allowed_{progs,cmds,maps,attachs} and token->userns->level
 * via CO-RE when a container calls bpf(BPF_TOKEN_CREATE). Blocks minting
 * tokens that delegate outside safe networking allowlists or init_user_ns.
 */
SEC("lsm/bpf_token_create")
long BPF_PROG(guard_bpf_token_create, struct bpf_token *token, union bpf_attr *attr,
	      const struct path *path, int ret)
{
	struct lsm_exe_id id = {};

	if (ret != 0)
		return clamp_lsm_ret(ret);

	read_current_exe_id(&id);

	if (!is_policy_enabled(POLICY_IDX_ALLOW_BPF_TOKENS, 0)) {
		const char dis_detail[SALG_NAME_LEN] = "BPF_TOKEN_CREATE_POLICY_DISABLED";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, dis_detail, 1);
		return -EPERM;
	}

	int tok_rc = validate_bpf_token_masks(token);
	if (tok_rc == -1) {
		const char ns_detail[SALG_NAME_LEN] = "BPF_TOKEN_CREATE_INIT_USERNS_DENIED";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, ns_detail, 1);
		return -EPERM;
	}
	if (tok_rc == -2) {
		const char unsafe_detail[SALG_NAME_LEN] = "BPF_TOKEN_CREATE_UNSAFE_TRACING_MASK";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, unsafe_detail, 1);
		return -EPERM;
	}
	if (tok_rc != 0) {
		const char mask_detail[SALG_NAME_LEN] = "BPF_TOKEN_CREATE_UNSAFE_DELEGATION_MASK";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, mask_detail, 1);
		return -EPERM;
	}

	if (is_policy_enabled(POLICY_IDX_AUDIT_BPF_TOKENS, 1)) {
		const char ok_detail[SALG_NAME_LEN] = "BPF_TOKEN_CREATE_MINTED";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_DELEGATED, 0, &id, ok_detail, 1);
	}

	return 0;
}

/*
 * 5. Linux 6.9+ BPF_TOKEN Command Mediator:
 * Verifies every token-backed bpf() command at execution time against safe
 * networking allowlist masks (progs, cmds, maps, attachs) and active policy.
 */
SEC("lsm/bpf_token_cmd")
long BPF_PROG(audit_bpf_token_cmd, const struct bpf_token *token, enum bpf_cmd cmd, int ret)
{
	struct lsm_exe_id id = {};

	if (ret != 0)
		return clamp_lsm_ret(ret);

	if (!is_policy_enabled(POLICY_IDX_ALLOW_BPF_TOKENS, 0)) {
		read_current_exe_id(&id);
		const char dis_detail[SALG_NAME_LEN] = "BPF_TOKEN_CMD_POLICY_DISABLED";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, dis_detail, 1);
		return -EPERM;
	}

	int tok_rc = validate_bpf_token_masks(token);
	if (tok_rc != 0) {
		read_current_exe_id(&id);
		const char unsafe_detail[SALG_NAME_LEN] = "BPF_TOKEN_CMD_UNSAFE_PROGS";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, unsafe_detail, 1);
		return -EPERM;
	}

	if (cmd < 0 || cmd >= 64 || (((1ULL << (__u32)cmd) & SAFE_TOKEN_CMD_MASK) == 0)) {
		read_current_exe_id(&id);
		const char cmd_detail[SALG_NAME_LEN] = "BPF_TOKEN_CMD_UNSAFE_CMD";
		emit_lsm_event(HOOK_ID_BPF_TOKEN_BLOCKED, 1, &id, cmd_detail, 1);
		return -EPERM;
	}

	return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";

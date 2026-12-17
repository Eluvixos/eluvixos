//go:build ignore
// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
/*
 * Axonwall Blackbox: Multi-Plane Extreme eBPF Threat-LLM Harvester
 *
 * Observation planes joined via socket_cookie + cgroup_id + pid:
 *   1. SEC("tc") tc_harvester_ingress / tc_harvester_egress:
 *      - Passive wire observation (always returns TC_ACT_OK).
 *      - Captures Tier-0 compact flow sketches (first 16 signed packet lengths,
 *        first 16 inter-arrival microsecond deltas, JA4T TCP options window/MSS/wscale,
 *        TLS ClientHello SNI prefix, DNS entropy heuristics).
 *      - Escalates to Tier-1 scrubbed L7 payload slices on dark-port hits,
 *        watchlist matches, anomalous memfd processes, or per-scope firehose mode.
 *   2. SEC("tracepoint/sched/sched_process_exec") tp_harvester_exec:
 *      - Captures host & K3s container process executions (pid, uid, cgroup_id, comm).
 *   3. SEC("tracepoint/syscalls/sys_enter_memfd_create") tp_harvester_memfd:
 *      - Flags fileless execution attempts in harvester_suspicious_pids and emits
 *        high-priority PROC_MEMFD telemetry events.
 *   4. SEC("uprobe/SSL_write") uprobe_harvester_ssl_write:
 *      - Guarded OpenSSL SSL_write(SSL *ssl, const void *buf, int num) cleartext
 *        capture for explicitly attached honeypot / allowlisted target binaries only.
 */

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include "bpf_minimal_defs.h"

#define HARVESTER_EVT_NET_SKETCH     1
#define HARVESTER_EVT_NET_PAYLOAD    2
#define HARVESTER_EVT_PROC_EXEC      3
#define HARVESTER_EVT_PROC_MEMFD     4
#define HARVESTER_EVT_TLS_CLEARTEXT  5

#define HARVESTER_DIR_INGRESS        0
#define HARVESTER_DIR_EGRESS         1

#define HARVESTER_ANOM_DARK_PORT     (1U << 0)
#define HARVESTER_ANOM_DNS_ENTROPY   (1U << 1)
#define HARVESTER_ANOM_MEMFD_PROC    (1U << 2)
#define HARVESTER_ANOM_WATCHLIST_HIT (1U << 3)
#define HARVESTER_ANOM_FIREHOSE      (1U << 4)
#define HARVESTER_ANOM_TLS_HELLO     (1U << 5)
/* Payload emitted only so userspace can derive episode features
 * (DNS entropy, TLS SNI); it is not Tier-1 evidence and userspace
 * must not store it as scrubbed payload unless another anomaly
 * flag on the same event escalated the flow. */
#define HARVESTER_ANOM_FEATURE_PAYLOAD (1U << 6)

/* JA4T capture state (harvester_flow_val.ja4t_flags, mirrored to
 * harvester_ring_event.tcp_option_flags). JA4T is defined on the
 * client SYN only: window/MSS/wscale from later packets or from a
 * SYN-ACK would fabricate a fingerprint for the wrong endpoint. */
#define HARVESTER_JA4T_SYN_SEEN      (1U << 0)
#define HARVESTER_JA4T_MSS_PRESENT   (1U << 1)
#define HARVESTER_JA4T_WSCALE_PRESENT (1U << 2)

#define HARVESTER_FEATURE_DNS_RESP_SENT (1U << 0)
/* Bound feature-payload volume per flow: enough for a segmented
 * ClientHello / DNS query stream to yield entropy+SNI, far below
 * capturing the encrypted application stream that follows. */
#define HARVESTER_FEATURE_MAX_BYTES  2048U
#define HARVESTER_PAYLOAD_BYTES      512U

#define HARVESTER_WATCH_TTL_NS       300000000000ULL /* 300s */

/* Runtime feature-bypass flags encoded inside existing harvester_runtime_cfg.pad0
 * (preserves 16-byte struct layout and default 0 == full scan behavior). */
#define HARVESTER_OPT_SKIP_DARK_PORTS (1U << 0)
#define HARVESTER_OPT_SKIP_WATCHLIST  (1U << 1)
#define HARVESTER_OPT_SKIP_EXEC_TP    (1U << 2)

struct harvester_runtime_cfg {
	__u8  enabled;
	__u8  firehose_mode;
	__u8  drop_tier1_backpressure;
	__u8  pad0;
	__u32 max_flow_payload_bytes;
	__u32 benign_sample_mod;
	__u32 pad1;
};

struct harvester_counters_val {
	__u64 packets_seen;
	__u64 tier0_events;
	__u64 tier1_payload_events;
	__u64 ringbuf_drops;
	__u64 dark_port_hits;
	__u64 memfd_alerts;
	__u64 tls_uprobe_events;
};

struct harvester_flow_key {
	__u32 src_v4;
	__u32 dst_v4;
	__u16 src_port;
	__u16 dst_port;
	__u8  proto;
	__u8  family;
	__u16 pad;
};

struct harvester_flow_val {
	__u64 socket_cookie;
	__u64 cgroup_id;
	__u64 first_seen_ns;
	__u64 last_seen_ns;
	__u64 byte_count;
	__u32 pkt_count;
	__u32 tier1_bytes_sent;
	__s16 pkt_sizes[16];
	__u32 iat_us[16];
	__u16 ja4t_window;
	__u16 ja4t_mss;
	__u8  tcp_flags_seen;
	__u8  ja4t_wscale;
	__u8  dns_high_entropy_chars;
	__u8  dns_qlen;
	__u8  tls_client_hello;
	__u8  tier1_escalated;
	__u8  sampled_benign;
	__u8  pad;
	__u8  sni[48];
	__u32 pad2;
	__u32 feature_bytes_sent;
	__u8  ja4t_options[40];
	__u8  ja4t_options_len;
	__u8  ja4t_flags;
	__u8  feature_flags;
	__u8  pad3[5];
};

struct harvester_watch_entry {
	__u64 expires_ns;
	__u32 reason_code;
	__u32 pad;
};

struct harvester_exe_id {
	__u64 dev;
	__u64 ino;
};

/* Minimal CO-RE kernel structures for task->mm->exe_file->f_inode identity */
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

struct task_struct {
	struct mm_struct *mm;
} __attribute__((preserve_access_index));

static __u64 (*const bpf_get_current_task)(void) =
	(void *)BPF_FUNC_get_current_task;

struct harvester_ring_event {
	__u64 ts_ns;
	__u64 socket_cookie;
	__u64 cgroup_id;
	__u64 byte_count;
	__u32 ifindex;
	__u32 pid;
	__u32 tid;
	__u32 pad_tid;
	__u32 uid;
	__u32 src_v4;
	__u32 dst_v4;
	__u32 pkt_count;
	__u32 iat_us[16];
	__s16 pkt_sizes[16];
	__u16 src_port;
	__u16 dst_port;
	__u16 tcp_window;
	__u16 tcp_mss;
	__u16 payload_len;
	__u8  event_type;
	__u8  direction;
	__u8  proto;
	__u8  anomaly_flags;
	__u8  tcp_flags;
	__u8  tcp_wscale;
	__u8  comm[16];
	__u8  sni[48];
	__u8  tcp_options[40];
	__u8  tcp_options_len;
	__u8  tcp_option_flags;
	__u8  pad_opts[6];
	__u8  payload[512];
};

const struct harvester_ring_event *unused_harvester_ring_event __attribute__((unused));

struct harvester_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/* Standard x86_64/arm64 minimal user pt_regs view */
struct harvester_pt_regs {
#if defined(__TARGET_ARCH_arm64)
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
#else
	__u64 r15;
	__u64 r14;
	__u64 r13;
	__u64 r12;
	__u64 rbp;
	__u64 rbx;
	__u64 r11;
	__u64 r10;
	__u64 r9;
	__u64 r8;
	__u64 rax;
	__u64 rcx;
	__u64 rdx;
	__u64 rsi;
	__u64 rdi;
	__u64 orig_rax;
	__u64 rip;
	__u64 cs;
	__u64 eflags;
	__u64 rsp;
	__u64 ss;
#endif
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 2 * 1024 * 1024);
} harvester_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct harvester_runtime_cfg);
} harvester_cfg_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct harvester_counters_val);
} harvester_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct harvester_flow_key);
	__type(value, struct harvester_flow_val);
} harvester_flow_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct harvester_watch_entry);
} harvester_watchlist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u16);
	__type(value, __u8);
} harvester_dark_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u64);
} harvester_suspicious_pids SEC(".maps");

struct harvester_sock_meta {
	__u64 cgroup_id;
	__u64 socket_cookie;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct harvester_exe_id);
	__type(value, __u8);
} harvester_uprobe_allowlist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct harvester_flow_key);
	__type(value, struct harvester_sock_meta);
} harvester_sock_cgroup SEC(".maps");

static __always_inline int read_current_harvester_exe_id(struct harvester_exe_id *out_id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = NULL;
	struct file *exe_file = NULL;
	struct inode *f_inode = NULL;
	struct super_block *i_sb = NULL;
	unsigned long ino = 0;
	unsigned int s_dev = 0;

	if (!task)
		return -1;
	if (bpf_probe_read_kernel(&mm, sizeof(mm), __builtin_preserve_access_index(&task->mm)) < 0 || !mm)
		return -1;
	if (bpf_probe_read_kernel(&exe_file, sizeof(exe_file), __builtin_preserve_access_index(&mm->exe_file)) < 0 || !exe_file)
		return -1;
	if (bpf_probe_read_kernel(&f_inode, sizeof(f_inode), __builtin_preserve_access_index(&exe_file->f_inode)) < 0 || !f_inode)
		return -1;
	if (bpf_probe_read_kernel(&ino, sizeof(ino), __builtin_preserve_access_index(&f_inode->i_ino)) < 0)
		return -1;
	if (bpf_probe_read_kernel(&i_sb, sizeof(i_sb), __builtin_preserve_access_index(&f_inode->i_sb)) < 0 || !i_sb)
		return -1;
	if (bpf_probe_read_kernel(&s_dev, sizeof(s_dev), __builtin_preserve_access_index(&i_sb->s_dev)) < 0)
		return -1;

	out_id->dev = (__u64)s_dev;
	out_id->ino = (__u64)ino;
	return 0;
}

/* Emit zero-initialized ringbuf record safely */
static __always_inline struct harvester_ring_event *reserve_harvester_event(struct harvester_counters_val *cnt)
{
	struct harvester_ring_event *ev = bpf_ringbuf_reserve(&harvester_events, sizeof(*ev), 0);
	if (!ev) {
		if (cnt)
			cnt->ringbuf_drops += 1;
		return NULL;
	}
	return ev;
}

/* Hunt S3-8: global rate limit for low-priority ringbuf emission
 * (feature payloads, sketches, exec tracepoints). Without it a
 * DNS/RST/exec flood fills the 2MB ringbuf and drops the events
 * that matter (dark-port, memfd). State lives in the suspicious-
 * pids LRU map under key 0 (never a real pid): value packs
 * window-second (32 bits) | feature/sketch count (16) | exec
 * count (16). Updates race across CPUs; the limit is approximate
 * by design. High-priority events never pass through here. */
#define HARVESTER_LOWPRI_MAX_PER_SEC 2000U

static __always_inline int harvester_lowpri_rate_ok(__u64 now_ns, int is_exec)
{
	__u32 key = 0;
	__u64 *state = bpf_map_lookup_elem(&harvester_suspicious_pids, &key);
	__u64 window_sec = now_ns / 1000000000ULL;
	if (!state || (*state >> 32) != window_sec) {
		__u64 init = (window_sec << 32) | (is_exec ? (1ULL << 16) : 1ULL);
		bpf_map_update_elem(&harvester_suspicious_pids, &key, &init, BPF_ANY);
		return 1;
	}
	__u32 count = is_exec ? ((__u32)(*state >> 16) & 0xFFFFU)
			      : ((__u32)*state & 0xFFFFU);
	if (count >= HARVESTER_LOWPRI_MAX_PER_SEC)
		return 0;
	*state += is_exec ? (1ULL << 16) : 1ULL;
	return 1;
}

/* Parse SYN TCP options into the flow's JA4T state: MSS, window
 * scale, and the option-kind order (NOPs included, EOL excluded)
 * that the JA4T fingerprint is defined over. Writes go to map-value
 * memory (variable offset is verifier-safe there, unlike stack).
 * Iteration cap covers the full 40-byte option area: the previous
 * 8-iteration cap missed MSS/wscale sitting behind >8 NOPs. */
static __always_inline void parse_tcp_options(struct __sk_buff *skb, __u32 opt_off, __u32 opt_len,
					      struct harvester_flow_val *fval)
{
	if (opt_len > 40)
		opt_len = 40;

	__u32 idx = 0;
#pragma unroll
	for (int iter = 0; iter < 40; iter++) {
		if (idx >= opt_len)
			break;
		__u8 kind = 0;
		if (bpf_skb_load_bytes(skb, opt_off + idx, &kind, sizeof(kind)) != 0)
			break;
		if (kind == 0)
			break;
		if (fval->ja4t_options_len < 40) {
			fval->ja4t_options[fval->ja4t_options_len] = kind;
			fval->ja4t_options_len += 1;
		}
		if (kind == 1) {
			idx += 1;
			continue;
		}
		if (idx + 1 >= opt_len)
			break;
		__u8 olen = 0;
		if (bpf_skb_load_bytes(skb, opt_off + idx + 1, &olen, sizeof(olen)) != 0)
			break;
		if (olen < 2 || idx + (__u32)olen > opt_len)
			break;
		if (kind == 2 && olen == 4) {
			__be16 mss_be = 0;
			if (bpf_skb_load_bytes(skb, opt_off + idx + 2, &mss_be, sizeof(mss_be)) == 0) {
				fval->ja4t_mss = bpf_ntohs(mss_be);
				fval->ja4t_flags |= HARVESTER_JA4T_MSS_PRESENT;
			}
		} else if (kind == 3 && olen == 3) {
			__u8 ws = 0;
			if (bpf_skb_load_bytes(skb, opt_off + idx + 2, &ws, sizeof(ws)) == 0) {
				fval->ja4t_wscale = ws;
				fval->ja4t_flags |= HARVESTER_JA4T_WSCALE_PRESENT;
			}
		}
		idx += (__u32)olen;
	}
}

static __always_inline int process_tc_packet(struct __sk_buff *skb, __u8 direction)
{
	__u32 zero = 0;
	struct harvester_runtime_cfg *cfg = bpf_map_lookup_elem(&harvester_cfg_map, &zero);
	if (!cfg || !cfg->enabled)
		return TC_ACT_OK;

	struct harvester_counters_val *cnt = bpf_map_lookup_elem(&harvester_counters, &zero);
	if (cnt)
		cnt->packets_seen += 1;

	struct ethhdr eth = {};
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) != 0)
		return TC_ACT_OK;

	__u16 h_proto = bpf_ntohs(eth.h_proto);
	__u32 l3_off = sizeof(eth);

	/* Hunt S3-12: peel up to two VLAN tags (QinQ). The old code
	 * peeled one, so double-tagged IPv4 evaded the harvester
	 * entirely while flow_tracker handled it. */
#pragma unroll
	for (int tag = 0; tag < 2; tag++) {
		if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD)
			break;
		struct harvester_vlan_hdr vh = {};
		if (bpf_skb_load_bytes(skb, l3_off, &vh, sizeof(vh)) != 0)
			return TC_ACT_OK;
		h_proto = bpf_ntohs(vh.h_vlan_encapsulated_proto);
		l3_off += sizeof(vh);
	}

	if (h_proto != ETH_P_IP) {
		/* IPv6/non-IP pass cleanly. IPv6 harvesting needs an
		 * ABI change (ring event/flow key carry IPv4 only);
		 * the gap is surfaced in SnapshotStatus coverage
		 * notes instead of being silent (Hunt S3-12). */
		return TC_ACT_OK;
	}

	struct iphdr iph = {};
	if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) != 0)
		return TC_ACT_OK;
	if (iph.version != 4 || iph.ihl < 5)
		return TC_ACT_OK;
	if (iph.protocol != IPPROTO_TCP && iph.protocol != IPPROTO_UDP && iph.protocol != IPPROTO_ICMP)
		return TC_ACT_OK;

	/* Pre-reassembly IPv4 fragment gating: count L3 bytes, skip L4 header parsing on trailing fragments */
	__u8 is_noninitial_frag4 = (iph.frag_off & bpf_htons(0x1FFF)) != 0 ? 1 : 0;

	__u32 l4_off = l3_off + ((__u32)iph.ihl * 4U);
	__u16 src_port = 0;
	__u16 dst_port = 0;
	__u8 tcp_flags = 0;
	__u16 tcp_win = 0;
	__u32 tcp_opt_off = 0;
	__u32 tcp_opt_len = 0;
	__u32 l7_off = l4_off;

	if (!is_noninitial_frag4) {
		if (iph.protocol == IPPROTO_TCP) {
			struct tcphdr tcph = {};
			if (bpf_skb_load_bytes(skb, l4_off, &tcph, sizeof(tcph)) != 0)
				return TC_ACT_OK;
			if (tcph.doff < 5)
				return TC_ACT_OK;
			src_port = bpf_ntohs(tcph.source);
			dst_port = bpf_ntohs(tcph.dest);
			tcp_win = bpf_ntohs(tcph.window);
			tcp_flags = (((__u8)tcph.fin) << 0) |
				    (((__u8)tcph.syn) << 1) |
				    (((__u8)tcph.rst) << 2) |
				    (((__u8)tcph.psh) << 3) |
				    (((__u8)tcph.ack) << 4) |
				    (((__u8)tcph.urg) << 5);
			__u32 tcp_hdr_len = (__u32)tcph.doff * 4U;
			tcp_opt_off = l4_off + sizeof(tcph);
			tcp_opt_len = tcp_hdr_len > sizeof(tcph) ? tcp_hdr_len - sizeof(tcph) : 0;
			l7_off = l4_off + tcp_hdr_len;
		} else if (iph.protocol == IPPROTO_UDP) {
			struct udphdr udph = {};
			if (bpf_skb_load_bytes(skb, l4_off, &udph, sizeof(udph)) != 0)
				return TC_ACT_OK;
			src_port = bpf_ntohs(udph.source);
			dst_port = bpf_ntohs(udph.dest);
			l7_off = l4_off + sizeof(udph);
		}
	}

	__u64 now_ns = bpf_ktime_get_ns();
	__u64 cgroup_id = bpf_skb_cgroup_id(skb);
	__u64 cookie = bpf_get_socket_cookie(skb);

	struct harvester_flow_key fkey = {};
	fkey.src_v4 = iph.saddr;
	fkey.dst_v4 = iph.daddr;
	fkey.src_port = src_port;
	fkey.dst_port = dst_port;
	fkey.proto = iph.protocol;
	fkey.family = 4;

	/* Correlate TC egress socket metadata to reverse-tuple TC ingress (where skb->sk == NULL) */
	if (!is_noninitial_frag4 && (iph.protocol == IPPROTO_TCP || iph.protocol == IPPROTO_UDP)) {
		if (direction == HARVESTER_DIR_EGRESS && (cgroup_id != 0 || cookie != 0)) {
			struct harvester_sock_meta smeta = {
				.cgroup_id = cgroup_id,
				.socket_cookie = cookie,
			};
			bpf_map_update_elem(&harvester_sock_cgroup, &fkey, &smeta, BPF_ANY);
		} else if (direction == HARVESTER_DIR_INGRESS && (cgroup_id == 0 || cookie == 0)) {
			struct harvester_flow_key rkey = {
				.src_v4 = iph.daddr,
				.dst_v4 = iph.saddr,
				.src_port = dst_port,
				.dst_port = src_port,
				.proto = iph.protocol,
				.family = 4,
			};
			struct harvester_sock_meta *smeta = bpf_map_lookup_elem(&harvester_sock_cgroup, &rkey);
			if (smeta) {
				if (cgroup_id == 0)
					cgroup_id = smeta->cgroup_id;
				if (cookie == 0)
					cookie = smeta->socket_cookie;
			}
		}
	}

	struct harvester_flow_val *fval = bpf_map_lookup_elem(&harvester_flow_state, &fkey);
	if (!fval) {
		struct harvester_flow_val init_val = {};
		init_val.socket_cookie = cookie;
		init_val.cgroup_id = cgroup_id;
		init_val.first_seen_ns = now_ns;
		init_val.last_seen_ns = now_ns;
		if (cfg->firehose_mode)
			init_val.tier1_escalated = 1;
		bpf_map_update_elem(&harvester_flow_state, &fkey, &init_val, BPF_ANY);
		fval = bpf_map_lookup_elem(&harvester_flow_state, &fkey);
		if (!fval)
			return TC_ACT_OK;
	}

	if (fval->socket_cookie == 0 && cookie != 0)
		fval->socket_cookie = cookie;
	if (fval->cgroup_id == 0 && cgroup_id != 0)
		fval->cgroup_id = cgroup_id;

	__u64 delta_us = 0;
	if (now_ns > fval->last_seen_ns)
		delta_us = (now_ns - fval->last_seen_ns) / 1000ULL;
	fval->last_seen_ns = now_ns;

	__u32 idx = fval->pkt_count;
	if (idx < 16) {
		__s32 signed_len = (__s32)(skb->len & 0x7FFF);
		if (direction == HARVESTER_DIR_INGRESS)
			signed_len = -signed_len;
		fval->pkt_sizes[idx] = (__s16)signed_len;
		fval->iat_us[idx] = delta_us > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)delta_us;
	}

	fval->pkt_count += 1;
	fval->byte_count += skb->len;
	__u8 new_tcp_flags = tcp_flags & ~fval->tcp_flags_seen;
	fval->tcp_flags_seen |= tcp_flags;
	/* JA4T from the client SYN only (SYN set, ACK clear), first
	 * SYN wins. The previous capture took the window from the
	 * first packet of any kind and MSS/wscale from SYN-ACKs too,
	 * so inbound flows carried the server's fingerprint and
	 * mid-stream flows carried a fabricated one. A flow whose SYN
	 * was never seen honestly reports no JA4T. */
	if (iph.protocol == IPPROTO_TCP && (tcp_flags & 0x02) && !(tcp_flags & 0x10) &&
	    !(fval->ja4t_flags & HARVESTER_JA4T_SYN_SEEN)) {
		fval->ja4t_flags |= HARVESTER_JA4T_SYN_SEEN;
		fval->ja4t_window = tcp_win;
		if (tcp_opt_len > 0)
			parse_tcp_options(skb, tcp_opt_off, tcp_opt_len, fval);
	}

	__u8 anom = 0;
	if (cfg->firehose_mode) {
		anom |= HARVESTER_ANOM_FIREHOSE;
		fval->tier1_escalated = 1;
	}

	/* Dark-port / honeypot trigger check (skip non-initial IPv4
	 * fragments to avoid spoofed ports). Hunt S3-9: ingress only —
	 * an egress packet to a canary port is an internal client
	 * connecting out (e.g. to a real Redis), not a probe. And the
	 * source is watchlisted only on an established interaction
	 * (ACK + payload, i.e. a completed handshake with a honeypot
	 * listener): a bare spoofed SYN previously watchlisted the
	 * victim's address for Tier-1 payload capture. */
	if (!(cfg->pad0 & HARVESTER_OPT_SKIP_DARK_PORTS) && !is_noninitial_frag4 &&
	    direction == HARVESTER_DIR_INGRESS && dst_port != 0) {
		__u8 *is_dark = bpf_map_lookup_elem(&harvester_dark_ports, &dst_port);
		if (is_dark) {
			anom |= HARVESTER_ANOM_DARK_PORT;
			fval->tier1_escalated = 1;
			if (cnt)
				cnt->dark_port_hits += 1;

			__u32 dark_l7_avail = skb->len > l7_off ? (skb->len - l7_off) : 0;
			if (iph.protocol == IPPROTO_TCP && (tcp_flags & 0x10) && dark_l7_avail > 0) {
				struct harvester_watch_entry w = {};
				w.expires_ns = now_ns + HARVESTER_WATCH_TTL_NS;
				w.reason_code = 1;
				bpf_map_update_elem(&harvester_watchlist_v4, &iph.saddr, &w, BPF_ANY);
			}
		}
	}

	/* Watchlist match on src or dst IP (skipped in O(1) when watchlist is empty) */
	if (!(cfg->pad0 & HARVESTER_OPT_SKIP_WATCHLIST)) {
		__u32 watch_src = iph.saddr;
		__u32 watch_dst = iph.daddr;
		struct harvester_watch_entry *ws = bpf_map_lookup_elem(&harvester_watchlist_v4, &watch_src);
		if (!ws)
			ws = bpf_map_lookup_elem(&harvester_watchlist_v4, &watch_dst);
		if (ws && (ws->expires_ns == 0 || ws->expires_ns >= now_ns)) {
			anom |= HARVESTER_ANOM_WATCHLIST_HIT;
			fval->tier1_escalated = 1;
		}
	}

	__u32 l7_avail = (!is_noninitial_frag4 && skb->len > l7_off) ? (skb->len - l7_off) : 0;

	__u8 is_dns = (!is_noninitial_frag4 &&
		       (iph.protocol == IPPROTO_UDP || iph.protocol == IPPROTO_TCP) &&
		       (src_port == 53 || dst_port == 53)) ? 1 : 0;

	/* Lightweight L7 inspection: TLS ClientHello detection and the
	 * DNS tunneling hint. The previous pkt_count<=4 gate missed
	 * ClientHellos after retransmits/STARTTLS/proxy preambles, so
	 * probe TCP payloads until a hello is seen (bounded), and
	 * require handshake type 1 so any 0x16 0x03 record (e.g. a
	 * ServerHello on the reverse tuple) does not count. */
	if (l7_avail >= 6 && iph.protocol == IPPROTO_TCP && !fval->tls_client_hello &&
	    fval->pkt_count <= 16) {
		__u8 probe[16] = {};
		if (bpf_skb_load_bytes(skb, l7_off, probe, 6) == 0 &&
		    probe[0] == 0x16 && probe[1] == 0x03 && probe[5] == 0x01) {
			fval->tls_client_hello = 1;
			anom |= HARVESTER_ANOM_TLS_HELLO;
		}
	}
	/* DNS tunneling hint only: query direction (dst port 53,
	 * QR=0) with a long first label. This flag merely escalates
	 * the payload to userspace, which parses the query name,
	 * computes real Shannon entropy, and decides the oracle —
	 * the flag alone never labels a flow. The previous
	 * digit/punctuation density count also fired on response
	 * flows (src port 53), i.e. on the resolver itself, and on
	 * ordinary names, which labelled ~93% of episodes
	 * silver_malicious. TCP DNS carries a 2-byte length prefix,
	 * shifting the header fields by two. */
	if (is_dns && dst_port == 53 && l7_avail >= 32) {
		__u8 probe[16] = {};
		__u32 dns_off = l7_off + (iph.protocol == IPPROTO_TCP ? 2 : 0);
		if (bpf_skb_load_bytes(skb, dns_off, probe, 16) == 0 &&
		    (probe[2] & 0x80) == 0 && probe[12] >= 32 && probe[12] <= 63) {
			fval->dns_qlen = probe[12];
			anom |= HARVESTER_ANOM_DNS_ENTROPY;
			fval->tier1_escalated = 1;
		}
	}

	__u8 emit_tier1 = 0;
	__u32 max_payload = cfg->max_flow_payload_bytes ? cfg->max_flow_payload_bytes : 4096;
	if (!cfg->drop_tier1_backpressure && fval->tier1_escalated && l7_avail > 0 && fval->tier1_bytes_sent < max_payload) {
		emit_tier1 = 1;
	}

	/* Feature payloads: the payload slices userspace needs to
	 * populate dns_entropy / SNI on *every* episode, not just
	 * escalated ones. Previously ordinary DNS and benign TLS
	 * flows only ever emitted sketches, so dns_entropy was 0 and
	 * SNI was 100% missing outside silver/firehose episodes.
	 *  - DNS query direction: every query packet (entropy +
	 *    query-volume evidence for the tunneling oracle).
	 *  - DNS response direction: first packet only (entropy for
	 *    the record; the resolver must never accrue volume).
	 *  - TLS: packets after the ClientHello is seen, byte-capped,
	 *    so a segmented/slow-drip hello can be reassembled.
	 * Userspace parses features from these and discards them;
	 * they are not stored as episode payload. */
	__u8 emit_feature = 0;
	if (!cfg->drop_tier1_backpressure && l7_avail > 0 &&
	    fval->feature_bytes_sent < HARVESTER_FEATURE_MAX_BYTES) {
		if (is_dns && dst_port == 53) {
			emit_feature = 1;
		} else if (is_dns && src_port == 53 &&
			   !(fval->feature_flags & HARVESTER_FEATURE_DNS_RESP_SENT)) {
			emit_feature = 1;
			fval->feature_flags |= HARVESTER_FEATURE_DNS_RESP_SENT;
		} else if (iph.protocol == IPPROTO_TCP && fval->tls_client_hello &&
			   fval->pkt_count <= 32) {
			emit_feature = 1;
		}
	}
	if (emit_feature)
		anom |= HARVESTER_ANOM_FEATURE_PAYLOAD;

	__u8 emit_sketch = 0;
	/* Hunt S3-8: FIN/RST sketches fire on the flag transition,
	 * not on every FIN/RST packet of a flood. */
	if (fval->pkt_count == 1 || fval->pkt_count == 8 || fval->pkt_count == 16 || (new_tcp_flags & 0x05)) {
		emit_sketch = 1;
	}

	if (!emit_tier1 && !emit_feature && !emit_sketch)
		return TC_ACT_OK;

	/* Hunt S3-8: feature/sketch-only emission is rate-limited so
	 * a DNS/RST flood cannot starve dark-port/memfd events out
	 * of the ringbuf. Tier-1 (escalated) payloads are exempt. */
	if (!emit_tier1 && !harvester_lowpri_rate_ok(now_ns, 0)) {
		if (cnt)
			cnt->ringbuf_drops += 1;
		return TC_ACT_OK;
	}

	struct harvester_ring_event *ev = reserve_harvester_event(cnt);
	if (!ev)
		return TC_ACT_OK;

	ev->ts_ns = now_ns;
	ev->socket_cookie = fval->socket_cookie;
	ev->cgroup_id = fval->cgroup_id ? fval->cgroup_id : cgroup_id;
	ev->byte_count = fval->byte_count;
	ev->ifindex = skb->ifindex;
	ev->pid = 0;
	ev->tid = 0;
	ev->pad_tid = 0;
	ev->uid = 0;
	ev->src_v4 = iph.saddr;
	ev->dst_v4 = iph.daddr;
	ev->pkt_count = fval->pkt_count;

#pragma unroll
	for (int i = 0; i < 16; i++) {
		ev->pkt_sizes[i] = fval->pkt_sizes[i];
		ev->iat_us[i] = fval->iat_us[i];
	}

	ev->src_port = src_port;
	ev->dst_port = dst_port;
	ev->tcp_window = fval->ja4t_window;
	ev->tcp_mss = fval->ja4t_mss;
	ev->payload_len = 0;
	ev->direction = direction;
	ev->proto = iph.protocol;
	ev->anomaly_flags = anom;
	ev->tcp_flags = fval->tcp_flags_seen;
	ev->tcp_wscale = fval->ja4t_wscale;
	ev->comm[0] = '\0';
	/* SNI is parsed in userspace from the feature payload; the
	 * kernel field stays zero rather than risking a verifier-
	 * fragile in-kernel TLS parser. */
	ev->sni[0] = '\0';
#pragma unroll
	for (int i = 0; i < 40; i++)
		ev->tcp_options[i] = fval->ja4t_options[i];
	ev->tcp_options_len = fval->ja4t_options_len;
	ev->tcp_option_flags = fval->ja4t_flags;

	if ((emit_tier1 || emit_feature) && l7_avail > 0) {
		ev->event_type = HARVESTER_EVT_NET_PAYLOAD;
		if (l7_avail >= HARVESTER_PAYLOAD_BYTES) {
			if (bpf_skb_load_bytes(skb, l7_off, ev->payload, HARVESTER_PAYLOAD_BYTES) == 0) {
				ev->payload_len = HARVESTER_PAYLOAD_BYTES;
				if (emit_tier1)
					fval->tier1_bytes_sent += HARVESTER_PAYLOAD_BYTES;
				if (emit_feature)
					fval->feature_bytes_sent += HARVESTER_PAYLOAD_BYTES;
			}
		} else {
			__u32 clen = l7_avail & 0x1FF;
			barrier_var(clen);
			clen &= 0x1FF;
			if (clen > 0 && bpf_skb_load_bytes(skb, l7_off, ev->payload, clen) == 0) {
				ev->payload_len = (__u16)clen;
				if (emit_tier1)
					fval->tier1_bytes_sent += clen;
				if (emit_feature)
					fval->feature_bytes_sent += clen;
			}
		}
		if (cnt && emit_tier1)
			cnt->tier1_payload_events += 1;
	} else {
		ev->event_type = HARVESTER_EVT_NET_SKETCH;
		if (cnt)
			cnt->tier0_events += 1;
	}

	bpf_ringbuf_submit(ev, 0);
	return TC_ACT_OK;
}

SEC("tc")
int tc_harvester_ingress(struct __sk_buff *skb)
{
	return process_tc_packet(skb, HARVESTER_DIR_INGRESS);
}

SEC("tc")
int tc_harvester_egress(struct __sk_buff *skb)
{
	return process_tc_packet(skb, HARVESTER_DIR_EGRESS);
}

SEC("tracepoint/sched/sched_process_exec")
int tp_harvester_exec(void *ctx)
{
	__u32 zero = 0;
	struct harvester_runtime_cfg *cfg = bpf_map_lookup_elem(&harvester_cfg_map, &zero);
	if (!cfg || !cfg->enabled || (cfg->pad0 & HARVESTER_OPT_SKIP_EXEC_TP))
		return 0;

	struct harvester_counters_val *cnt = bpf_map_lookup_elem(&harvester_counters, &zero);
	/* Hunt S3-8: exec events are low-priority context; rate-limit
	 * them so an exec flood cannot fill the ringbuf. Memfd events
	 * (separate tracepoint) are never limited. */
	if (!harvester_lowpri_rate_ok(bpf_ktime_get_ns(), 1)) {
		if (cnt)
			cnt->ringbuf_drops += 1;
		return 0;
	}
	struct harvester_ring_event *ev = reserve_harvester_event(cnt);
	if (!ev)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);

	ev->ts_ns = bpf_ktime_get_ns();
	ev->socket_cookie = 0;
	ev->cgroup_id = bpf_get_current_cgroup_id();
	ev->byte_count = 0;
	ev->ifindex = 0;
	ev->pid = tgid;
	ev->tid = (__u32)pid_tgid;
	ev->pad_tid = 0;
	ev->uid = (__u32)bpf_get_current_uid_gid();
	ev->src_v4 = 0;
	ev->dst_v4 = 0;
	ev->pkt_count = 0;
	ev->src_port = 0;
	ev->dst_port = 0;
	ev->tcp_window = 0;
	ev->tcp_mss = 0;
	ev->payload_len = 0;
	ev->event_type = HARVESTER_EVT_PROC_EXEC;
	ev->direction = 0;
	ev->proto = 0;
	ev->anomaly_flags = 0;
	ev->tcp_flags = 0;
	ev->tcp_wscale = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	ev->sni[0] = '\0';

	if (bpf_map_lookup_elem(&harvester_suspicious_pids, &tgid))
		ev->anomaly_flags |= HARVESTER_ANOM_MEMFD_PROC;

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_harvester_memfd(void *ctx)
{
	__u32 zero = 0;
	struct harvester_runtime_cfg *cfg = bpf_map_lookup_elem(&harvester_cfg_map, &zero);
	if (!cfg || !cfg->enabled || (cfg->pad0 & HARVESTER_OPT_SKIP_EXEC_TP))
		return 0;

	__u64 now_ns = bpf_ktime_get_ns();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);

	bpf_map_update_elem(&harvester_suspicious_pids, &tgid, &now_ns, BPF_ANY);

	struct harvester_counters_val *cnt = bpf_map_lookup_elem(&harvester_counters, &zero);
	if (cnt)
		cnt->memfd_alerts += 1;

	struct harvester_ring_event *ev = reserve_harvester_event(cnt);
	if (!ev)
		return 0;

	ev->ts_ns = now_ns;
	ev->socket_cookie = 0;
	ev->cgroup_id = bpf_get_current_cgroup_id();
	ev->byte_count = 0;
	ev->ifindex = 0;
	ev->pid = tgid;
	ev->tid = (__u32)pid_tgid;
	ev->pad_tid = 0;
	ev->uid = (__u32)bpf_get_current_uid_gid();
	ev->src_v4 = 0;
	ev->dst_v4 = 0;
	ev->pkt_count = 0;
	ev->src_port = 0;
	ev->dst_port = 0;
	ev->tcp_window = 0;
	ev->tcp_mss = 0;
	ev->payload_len = 0;
	ev->event_type = HARVESTER_EVT_PROC_MEMFD;
	ev->direction = 0;
	ev->proto = 0;
	ev->anomaly_flags = HARVESTER_ANOM_MEMFD_PROC;
	ev->tcp_flags = 0;
	ev->tcp_wscale = 0;
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	ev->sni[0] = '\0';

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

SEC("uprobe/SSL_write")
int uprobe_harvester_ssl_write(struct harvester_pt_regs *ctx)
{
	__u32 zero = 0;
	struct harvester_runtime_cfg *cfg = bpf_map_lookup_elem(&harvester_cfg_map, &zero);
	if (!cfg || !cfg->enabled || cfg->drop_tier1_backpressure)
		return 0;

	/* Enforce in-kernel (s_dev, i_ino) allowlist even if attached to a shared library */
	struct harvester_exe_id exe_id = {};
	if (read_current_harvester_exe_id(&exe_id) < 0)
		return 0;
	if (!bpf_map_lookup_elem(&harvester_uprobe_allowlist, &exe_id))
		return 0;

	struct harvester_counters_val *cnt = bpf_map_lookup_elem(&harvester_counters, &zero);
	if (cnt)
		cnt->tls_uprobe_events += 1;

	const void *buf_ptr = NULL;
	__u32 write_len = 0;
#if defined(__TARGET_ARCH_arm64)
	buf_ptr = (const void *)ctx->regs[1];
	write_len = (__u32)ctx->regs[2];
#else
	buf_ptr = (const void *)ctx->rsi;
	write_len = (__u32)ctx->rdx;
#endif
	if (!buf_ptr || write_len == 0)
		return 0;

	struct harvester_ring_event *ev = reserve_harvester_event(cnt);
	if (!ev)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	ev->ts_ns = bpf_ktime_get_ns();
	ev->socket_cookie = 0;
	ev->cgroup_id = bpf_get_current_cgroup_id();
	ev->byte_count = write_len;
	ev->ifindex = 0;
	ev->pid = (__u32)(pid_tgid >> 32);
	ev->tid = (__u32)pid_tgid;
	ev->pad_tid = 0;
	ev->uid = (__u32)bpf_get_current_uid_gid();
	ev->src_v4 = 0;
	ev->dst_v4 = 0;
	ev->pkt_count = 1;
	ev->src_port = 0;
	ev->dst_port = 0;
	ev->tcp_window = 0;
	ev->tcp_mss = 0;
	ev->event_type = HARVESTER_EVT_TLS_CLEARTEXT;
	ev->direction = HARVESTER_DIR_EGRESS;
	ev->proto = IPPROTO_TCP;
	ev->anomaly_flags = 0;
	ev->tcp_flags = 0;
	ev->tcp_wscale = 0;
	__builtin_memset(ev->pkt_sizes, 0, sizeof(ev->pkt_sizes));
	__builtin_memset(ev->iat_us, 0, sizeof(ev->iat_us));
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	ev->sni[0] = '\0';

	if (write_len >= HARVESTER_PAYLOAD_BYTES) {
		if (bpf_probe_read_user(ev->payload, HARVESTER_PAYLOAD_BYTES, buf_ptr) == 0) {
			ev->payload_len = HARVESTER_PAYLOAD_BYTES;
		} else {
			ev->payload_len = 0;
		}
	} else {
		__u32 clen = write_len & 0x1FF;
		barrier_var(clen);
		clen &= 0x1FF;
		if (clen > 0 && bpf_probe_read_user(ev->payload, clen, buf_ptr) == 0) {
			ev->payload_len = (__u16)clen;
		} else {
			ev->payload_len = 0;
		}
	}

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

char _license[] SEC("license") = "Dual BSD/GPL";

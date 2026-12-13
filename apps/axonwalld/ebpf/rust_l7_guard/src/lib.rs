#![no_std]
#![allow(non_upper_case_globals)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

// XDP return verdicts
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

// Linux BPF map types
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;

// L7 Event types
const L7_EVT_DNS_QUERY: u8 = 1;
const L7_EVT_DNS_ANY_DROP: u8 = 2;
const L7_EVT_DNS_TUNNEL_DROP: u8 = 3;
const L7_EVT_DNS_DOMAIN_DROP: u8 = 4;
const L7_EVT_TLS_CLIENT_HELLO: u8 = 5;
const L7_EVT_TLS_SNI_DROP: u8 = 6;
const L7_EVT_QUIC_INITIAL: u8 = 7;

// Drop reason codes
const L7_REASON_DNS_ANY: u32 = 101;
const L7_REASON_DNS_TUNNEL: u32 = 102;
const L7_REASON_DOMAIN_BLOCKLIST: u32 = 103;

const L7_RB_DEFAULT_MAX_PER_SEC: u32 = 64;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_AUTH: u8 = 51;
const NEXTHDR_DEST: u8 = 60;

#[repr(C)]
pub struct XdpMd {
    pub data: u32,
    pub data_end: u32,
    pub data_meta: u32,
    pub ingress_ifindex: u32,
    pub rx_queue_index: u32,
    pub egress_ifindex: u32,
}

#[repr(C)]
pub struct BpfMapDef {
    pub ty: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct L7GuardCfg {
    pub initialized: u8,
    pub enabled: u8,
    pub block_dns_any: u8,
    pub block_dns_tunnel: u8,
    pub emit_events: u8,
    pub dns_max_label_len: u8,
    pub dns_entropy_min: u8,
    pub pad0: u8,
    pub max_events_per_sec: u16,
    pub pad1: [u8; 6],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct L7GuardStats {
    pub inspected_packets: u64,
    pub dns_queries: u64,
    pub dns_any_drops: u64,
    pub dns_tunnel_drops: u64,
    pub dns_domain_drops: u64,
    pub tls_client_hellos: u64,
    pub tls_sni_drops: u64,
    pub quic_initials: u64,
    pub http_requests: u64,
    pub malformed_l7_drops: u64,
    pub ringbuf_events: u64,
    pub ringbuf_drops: u64,
    pub xdp_pass: u64,
}

#[repr(C)]
pub struct L7DomainBlockVal {
    pub drop_packets: AtomicU64,
    pub drop_bytes: AtomicU64,
    pub expires_ns: u64,
    pub reason_code: u32,
    pub active: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct L7RbRateState {
    pub window_ns: u64,
    pub emitted: u32,
    pub pad: u32,
}

#[repr(C)]
pub struct L7GuardEvent {
    pub ts_ns: u64,
    pub src_v4: u32,
    pub dst_v4: u32,
    pub src_ip6: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub qtype: u16,
    pub pkt_len: u16,
    pub reason_code: u32,
    pub event_type: u8,
    pub verdict: u8,
    pub family: u8,
    pub protocol: u8,
    pub domain: [u8; 64],
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_cfg_map: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_ARRAY,
    key_size: 4,
    value_size: 16,
    max_entries: 1,
    map_flags: 0,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_stats_map: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_PERCPU_ARRAY,
    key_size: 4,
    value_size: 104,
    max_entries: 1,
    map_flags: 0,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_domain_block_map: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_HASH,
    key_size: 64,
    value_size: 32,
    max_entries: 4096,
    map_flags: 0,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_rb_rate_map: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_PERCPU_ARRAY,
    key_size: 4,
    value_size: 16,
    max_entries: 1,
    map_flags: 0,
};

// Per-CPU 64-byte domain key scratch avoids variable-offset stack indexing on Linux < 6.x verifiers.
#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_scratch_map: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_PERCPU_ARRAY,
    key_size: 4,
    value_size: 64,
    max_entries: 1,
    map_flags: 0,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "maps")]
pub static l7_events_rb: BpfMapDef = BpfMapDef {
    ty: BPF_MAP_TYPE_RINGBUF,
    key_size: 0,
    value_size: 0,
    max_entries: 65536,
    map_flags: 0,
};

#[inline(always)]
unsafe fn bpf_map_lookup_elem(map: *const BpfMapDef, key: *const c_void) -> *mut c_void {
    let func: unsafe extern "C" fn(*const BpfMapDef, *const c_void) -> *mut c_void =
        unsafe { core::mem::transmute(1usize) };
    unsafe { func(map, key) }
}

#[inline(always)]
unsafe fn bpf_ktime_get_ns() -> u64 {
    let func: unsafe extern "C" fn() -> u64 = unsafe { core::mem::transmute(5usize) };
    unsafe { func() }
}

#[inline(always)]
unsafe fn bpf_ringbuf_reserve(map: *const BpfMapDef, size: u64, flags: u64) -> *mut c_void {
    let func: unsafe extern "C" fn(*const BpfMapDef, u64, u64) -> *mut c_void =
        unsafe { core::mem::transmute(131usize) };
    unsafe { func(map, size, flags) }
}

#[inline(always)]
unsafe fn bpf_ringbuf_submit(data: *mut c_void, flags: u64) {
    let func: unsafe extern "C" fn(*mut c_void, u64) =
        unsafe { core::mem::transmute(132usize) };
    unsafe { func(data, flags) };
}

#[inline(always)]
fn read_u8(ptr: *const u8, data_end: *const u8) -> Option<(*const u8, u8)> {
    let next = ptr.wrapping_add(1);
    if next > data_end {
        return None;
    }
    let v = unsafe { ptr::read_unaligned(ptr) };
    Some((next, v))
}

#[inline(always)]
fn read_be16(ptr: *const u8, data_end: *const u8) -> Option<(*const u8, u16)> {
    let next = ptr.wrapping_add(2);
    if next > data_end {
        return None;
    }
    let b0 = unsafe { ptr::read_unaligned(ptr) } as u16;
    let b1 = unsafe { ptr::read_unaligned(ptr.wrapping_add(1)) } as u16;
    Some((next, (b0 << 8) | b1))
}

#[inline(always)]
fn read_be32(ptr: *const u8, data_end: *const u8) -> Option<(*const u8, u32)> {
    let next = ptr.wrapping_add(4);
    if next > data_end {
        return None;
    }
    let b0 = unsafe { ptr::read_unaligned(ptr) } as u32;
    let b1 = unsafe { ptr::read_unaligned(ptr.wrapping_add(1)) } as u32;
    let b2 = unsafe { ptr::read_unaligned(ptr.wrapping_add(2)) } as u32;
    let b3 = unsafe { ptr::read_unaligned(ptr.wrapping_add(3)) } as u32;
    Some((next, (b0 << 24) | (b1 << 16) | (b2 << 8) | b3))
}

#[inline(always)]
fn read_u32_le(ptr: *const u8, data_end: *const u8) -> Option<u32> {
    let next = ptr.wrapping_add(4);
    if next > data_end {
        return None;
    }
    let b0 = unsafe { ptr::read_unaligned(ptr) } as u32;
    let b1 = unsafe { ptr::read_unaligned(ptr.wrapping_add(1)) } as u32;
    let b2 = unsafe { ptr::read_unaligned(ptr.wrapping_add(2)) } as u32;
    let b3 = unsafe { ptr::read_unaligned(ptr.wrapping_add(3)) } as u32;
    Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
}

#[inline(always)]
fn advance_bounded(ptr: *const u8, data_end: *const u8, n: usize) -> Option<*const u8> {
    let capped = n & 0x3FF;
    let next = ptr.wrapping_add(capped);
    if next > data_end {
        return None;
    }
    Some(next)
}

#[inline(always)]
fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { b + 32 } else { b }
}

#[inline(always)]
unsafe fn zero_domain_scratch(scratch: *mut u8) {
    let words = scratch as *mut u64;
    let mut i = 0usize;
    while i < 8 {
        unsafe { ptr::write_unaligned(words.add(i), 0) };
        i += 1;
    }
}

#[inline(always)]
unsafe fn emit_l7_event(
    cfg: &L7GuardCfg,
    stats: Option<&mut L7GuardStats>,
    now_ns: u64,
    family: u8,
    protocol: u8,
    src_v4: u32,
    dst_v4: u32,
    src_ip6_ptr: *const u8,
    data_end: *const u8,
    src_port: u16,
    dst_port: u16,
    qtype: u16,
    pkt_len: u16,
    event_type: u8,
    verdict: u8,
    reason_code: u32,
    domain_scratch: *const u8,
) {
    if cfg.emit_events == 0 {
        return;
    }
    let max_per_sec = if cfg.max_events_per_sec > 0 {
        cfg.max_events_per_sec as u32
    } else {
        L7_RB_DEFAULT_MAX_PER_SEC
    };

    let zero: u32 = 0;
    let rate_ptr =
        unsafe { bpf_map_lookup_elem(&raw const l7_rb_rate_map, (&raw const zero) as *const c_void) }
            as *mut L7RbRateState;
    if !rate_ptr.is_null() {
        let rate = unsafe { &mut *rate_ptr };
        if now_ns > rate.window_ns && now_ns.wrapping_sub(rate.window_ns) < 1_000_000_000 {
            if rate.emitted >= max_per_sec {
                if let Some(st) = stats {
                    st.ringbuf_drops = st.ringbuf_drops.wrapping_add(1);
                }
                return;
            }
            rate.emitted = rate.emitted.wrapping_add(1);
        } else {
            rate.window_ns = now_ns;
            rate.emitted = 1;
        }
    }

    let raw_ev = unsafe {
        bpf_ringbuf_reserve(
            &raw const l7_events_rb,
            core::mem::size_of::<L7GuardEvent>() as u64,
            0,
        )
    };
    if raw_ev.is_null() {
        if let Some(st) = stats {
            st.ringbuf_drops = st.ringbuf_drops.wrapping_add(1);
        }
        return;
    }

    let ev = unsafe { &mut *(raw_ev as *mut L7GuardEvent) };
    ev.ts_ns = now_ns;
    ev.src_v4 = src_v4;
    ev.dst_v4 = dst_v4;

    let mut i = 0usize;
    while i < 16 {
        let b = if !src_ip6_ptr.is_null() && src_ip6_ptr.wrapping_add(16) <= data_end {
            unsafe { ptr::read_unaligned(src_ip6_ptr.add(i)) }
        } else {
            0
        };
        ev.src_ip6[i] = b;
        i += 1;
    }

    ev.src_port = src_port;
    ev.dst_port = dst_port;
    ev.qtype = qtype;
    ev.pkt_len = pkt_len;
    ev.reason_code = reason_code;
    ev.event_type = event_type;
    ev.verdict = verdict;
    ev.family = family;
    ev.protocol = protocol;

    let dst_dom_words = (&raw mut ev.domain) as *mut u64;
    if !domain_scratch.is_null() {
        let src_dom_words = domain_scratch as *const u64;
        let mut w = 0usize;
        while w < 8 {
            let val = unsafe { ptr::read_unaligned(src_dom_words.add(w)) };
            unsafe { ptr::write_unaligned(dst_dom_words.add(w), val) };
            w += 1;
        }
    } else {
        let mut w = 0usize;
        while w < 8 {
            unsafe { ptr::write_unaligned(dst_dom_words.add(w), 0) };
            w += 1;
        }
    }

    unsafe { bpf_ringbuf_submit(raw_ev, 0) };
    if let Some(st) = stats {
        st.ringbuf_events = st.ringbuf_events.wrapping_add(1);
    }
}

#[inline(always)]
unsafe fn check_domain_blocklist(
    scratch: *const u8,
    now_ns: u64,
    pkt_len: u64,
) -> Option<u32> {
    if scratch.is_null() {
        return None;
    }
    let val_ptr =
        unsafe { bpf_map_lookup_elem(&raw const l7_domain_block_map, scratch as *const c_void) }
            as *mut L7DomainBlockVal;
    if val_ptr.is_null() {
        return None;
    }
    let val = unsafe { &mut *val_ptr };
    if val.active != 1 {
        return None;
    }
    if val.expires_ns != 0 && now_ns >= val.expires_ns {
        return None;
    }
    val.drop_packets.fetch_add(1, Ordering::Relaxed);
    val.drop_bytes.fetch_add(pkt_len, Ordering::Relaxed);
    Some(if val.reason_code != 0 {
        val.reason_code
    } else {
        L7_REASON_DOMAIN_BLOCKLIST
    })
}

#[inline(always)]
fn finish_pass(stats: Option<&mut L7GuardStats>) -> u32 {
    if let Some(st) = stats {
        st.xdp_pass = st.xdp_pass.wrapping_add(1);
    }
    XDP_PASS
}

#[inline(always)]
fn pass_no_stats() -> u32 {
    let zero: u32 = 0;
    let ptr =
        unsafe { bpf_map_lookup_elem(&raw const l7_stats_map, (&raw const zero) as *const c_void) }
            as *mut L7GuardStats;
    if !ptr.is_null() {
        let st = unsafe { &mut *ptr };
        st.xdp_pass = st.xdp_pass.wrapping_add(1);
    }
    XDP_PASS
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "xdp")]
pub extern "C" fn xdp_l7_guard(ctx: *const XdpMd) -> u32 {
    if ctx.is_null() {
        return XDP_PASS;
    }

    let zero: u32 = 0;
    let mut cfg = L7GuardCfg {
        initialized: 0,
        enabled: 1,
        block_dns_any: 1,
        block_dns_tunnel: 0,
        emit_events: 1,
        dns_max_label_len: 44,
        dns_entropy_min: 20,
        pad0: 0,
        max_events_per_sec: L7_RB_DEFAULT_MAX_PER_SEC as u16,
        pad1: [0; 6],
    };

    let cfg_ptr =
        unsafe { bpf_map_lookup_elem(&raw const l7_cfg_map, (&raw const zero) as *const c_void) }
            as *const L7GuardCfg;
    if !cfg_ptr.is_null() {
        let map_cfg = unsafe { &*cfg_ptr };
        if map_cfg.initialized != 0 {
            if map_cfg.enabled == 0 {
                return pass_no_stats();
            }
            cfg = *map_cfg;
        }
    }

    let data_addr = unsafe { ptr::read_volatile(&raw const (*ctx).data) } as usize;
    let data_end_addr = unsafe { ptr::read_volatile(&raw const (*ctx).data_end) } as usize;
    if data_end_addr <= data_addr {
        return pass_no_stats();
    }

    let cur = data_addr as *const u8;
    let data_end = data_end_addr as *const u8;
    let pkt_len = data_end_addr.saturating_sub(data_addr) as u64;
    let pkt_len_u16 = if pkt_len > 65535 { 65535 } else { pkt_len as u16 };

    // Read Ethernet header (dst 6B + src 6B + ethertype 2B = 14B)
    let eth_after = match advance_bounded(cur, data_end, 12) {
        Some(p) => p,
        None => return pass_no_stats(),
    };
    let (mut nh, mut h_proto) = match read_be16(eth_after, data_end) {
        Some(v) => v,
        None => return pass_no_stats(),
    };

    let mut vlan_step = 0u8;
    while vlan_step < 2 {
        if h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD {
            let v_after = match advance_bounded(nh, data_end, 2) {
                Some(p) => p,
                None => return pass_no_stats(),
            };
            let (next_nh, next_proto) = match read_be16(v_after, data_end) {
                Some(v) => v,
                None => return pass_no_stats(),
            };
            nh = next_nh;
            h_proto = next_proto;
        }
        vlan_step += 1;
    }

    let family: u8;
    let proto: u8;
    let mut src_v4: u32 = 0;
    let mut dst_v4: u32 = 0;
    let mut src_ip6_ptr: *const u8 = ptr::null();
    let l4: *const u8;

    if h_proto == ETH_P_IP {
        family = 4;
        if nh.wrapping_add(20) > data_end {
            return pass_no_stats();
        }
        let ver_ihl = unsafe { ptr::read_unaligned(nh) };
        let ihl = ((ver_ihl & 0x0F) as usize) * 4;
        if (ver_ihl >> 4) != 4 || ihl < 20 || ihl > 60 {
            return pass_no_stats();
        }
        let frag_off = match read_be16(nh.wrapping_add(6), data_end) {
            Some((_, f)) => f,
            None => return pass_no_stats(),
        };
        if (frag_off & 0x1FFF) != 0 {
            return pass_no_stats();
        }
        proto = unsafe { ptr::read_unaligned(nh.wrapping_add(9)) };
        src_v4 = match read_u32_le(nh.wrapping_add(12), data_end) {
            Some(v) => v,
            None => return pass_no_stats(),
        };
        dst_v4 = match read_u32_le(nh.wrapping_add(16), data_end) {
            Some(v) => v,
            None => return pass_no_stats(),
        };
        l4 = match advance_bounded(nh, data_end, ihl) {
            Some(p) => p,
            None => return pass_no_stats(),
        };
    } else if h_proto == ETH_P_IPV6 {
        family = 6;
        if nh.wrapping_add(40) > data_end {
            return pass_no_stats();
        }
        let mut nexthdr = unsafe { ptr::read_unaligned(nh.wrapping_add(6)) };
        src_ip6_ptr = nh.wrapping_add(8);
        let mut ext = nh.wrapping_add(40);
        let mut is_noninit_frag = false;

        let mut i = 0u8;
        while i < 4 {
            if nexthdr == NEXTHDR_HOP || nexthdr == NEXTHDR_ROUTING || nexthdr == NEXTHDR_DEST {
                if ext.wrapping_add(2) > data_end {
                    break;
                }
                let next = unsafe { ptr::read_unaligned(ext) };
                let hdrlen = unsafe { ptr::read_unaligned(ext.wrapping_add(1)) };
                let hdr_bytes = ((hdrlen as usize) + 1) * 8;
                if hdr_bytes > 256 || ext.wrapping_add(hdr_bytes) > data_end {
                    break;
                }
                nexthdr = next;
                ext = ext.wrapping_add(hdr_bytes);
            } else if nexthdr == NEXTHDR_FRAGMENT {
                if ext.wrapping_add(8) > data_end {
                    break;
                }
                let next = unsafe { ptr::read_unaligned(ext) };
                let frag = match read_be16(ext.wrapping_add(2), data_end) {
                    Some((_, f)) => f,
                    None => break,
                };
                if (frag & 0xFFF8) != 0 {
                    is_noninit_frag = true;
                }
                nexthdr = next;
                ext = ext.wrapping_add(8);
            } else if nexthdr == NEXTHDR_AUTH {
                if ext.wrapping_add(2) > data_end {
                    break;
                }
                let next = unsafe { ptr::read_unaligned(ext) };
                let hdrlen = unsafe { ptr::read_unaligned(ext.wrapping_add(1)) };
                let hdr_bytes = ((hdrlen as usize) + 2) * 4;
                if hdr_bytes > 256 || ext.wrapping_add(hdr_bytes) > data_end {
                    break;
                }
                nexthdr = next;
                ext = ext.wrapping_add(hdr_bytes);
            } else {
                break;
            }
            i += 1;
        }
        if is_noninit_frag {
            return pass_no_stats();
        }
        proto = nexthdr;
        l4 = ext;
    } else {
        return pass_no_stats();
    }

    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return pass_no_stats();
    }

    let stats_ptr =
        unsafe { bpf_map_lookup_elem(&raw const l7_stats_map, (&raw const zero) as *const c_void) }
            as *mut L7GuardStats;
    let mut stats_opt = if stats_ptr.is_null() {
        None
    } else {
        let st = unsafe { &mut *stats_ptr };
        st.inspected_packets = st.inspected_packets.wrapping_add(1);
        Some(st)
    };

    let (src_port, dst_port, l7_ptr) = if proto == IPPROTO_TCP {
        if l4.wrapping_add(20) > data_end {
            return finish_pass(stats_opt);
        }
        let (_, sp) = match read_be16(l4, data_end) {
            Some(v) => v,
            None => return finish_pass(stats_opt),
        };
        let (_, dp) = match read_be16(l4.wrapping_add(2), data_end) {
            Some(v) => v,
            None => return finish_pass(stats_opt),
        };
        let doff_byte = unsafe { ptr::read_unaligned(l4.wrapping_add(12)) };
        let doff_bytes = ((doff_byte >> 4) as usize) * 4;
        if doff_bytes < 20 || doff_bytes > 60 {
            return finish_pass(stats_opt);
        }
        let payload = match advance_bounded(l4, data_end, doff_bytes) {
            Some(p) => p,
            None => return finish_pass(stats_opt),
        };
        (sp, dp, payload)
    } else {
        if l4.wrapping_add(8) > data_end {
            return finish_pass(stats_opt);
        }
        let (_, sp) = match read_be16(l4, data_end) {
            Some(v) => v,
            None => return finish_pass(stats_opt),
        };
        let (_, dp) = match read_be16(l4.wrapping_add(2), data_end) {
            Some(v) => v,
            None => return finish_pass(stats_opt),
        };
        (sp, dp, l4.wrapping_add(8))
    };

    if l7_ptr >= data_end {
        return finish_pass(stats_opt);
    }

    let now_ns = unsafe { bpf_ktime_get_ns() };

    // 1. DNS Inspector & Guard (UDP port 53, or TCP port 53 with 2-byte length prefix)
    if (proto == IPPROTO_UDP || proto == IPPROTO_TCP) && (dst_port == 53 || src_port == 53) {
        let dns_hdr = if proto == IPPROTO_TCP {
            match read_be16(l7_ptr, data_end) {
                Some((p, _len)) => p,
                None => return finish_pass(stats_opt),
            }
        } else {
            l7_ptr
        };

        if dns_hdr.wrapping_add(12) > data_end {
            return finish_pass(stats_opt);
        }
        let flags_hi = unsafe { ptr::read_unaligned(dns_hdr.wrapping_add(2)) };
        let (_, qdcount) = match read_be16(dns_hdr.wrapping_add(4), data_end) {
            Some(v) => v,
            None => return finish_pass(stats_opt),
        };

        // Inspect DNS queries (QR == 0 && QDCOUNT >= 1)
        if (flags_hi & 0x80) == 0 && qdcount > 0 {
            if let Some(st) = stats_opt.as_deref_mut() {
                st.dns_queries = st.dns_queries.wrapping_add(1);
            }

            let scratch = unsafe {
                bpf_map_lookup_elem(&raw const l7_scratch_map, (&raw const zero) as *const c_void)
            } as *mut u8;

            if !scratch.is_null() {
                unsafe { zero_domain_scratch(scratch) };

                let mut qp = dns_hdr.wrapping_add(12);
                let mut rem_label: u8 = 0;
                let mut out_len: usize = 0;
                let mut max_label: u8 = 0;
                let mut entropy_chars: u8 = 0;
                let mut done = false;
                let mut malformed = false;

                let mut step = 0u8;
                while step < 63 {
                    let (next_p, raw_b) = match read_u8(qp, data_end) {
                        Some(v) => v,
                        None => {
                            malformed = true;
                            break;
                        }
                    };
                    qp = next_p;
                    if rem_label == 0 {
                        if raw_b == 0 {
                            done = true;
                            break;
                        }
                        if (raw_b & 0xC0) != 0 || raw_b > 63 {
                            malformed = true;
                            break;
                        }
                        if out_len > 0 && out_len < 63 {
                            unsafe { ptr::write_unaligned(scratch.add(out_len), b'.') };
                            out_len += 1;
                        }
                        rem_label = raw_b;
                        if raw_b > max_label {
                            max_label = raw_b;
                        }
                    } else {
                        let lc = ascii_lower(raw_b);
                        if (lc >= b'0' && lc <= b'9') || lc == b'-' || lc == b'_' {
                            entropy_chars = entropy_chars.saturating_add(1);
                        }
                        if out_len < 63 {
                            unsafe { ptr::write_unaligned(scratch.add(out_len), lc) };
                            out_len += 1;
                        }
                        rem_label -= 1;
                    }
                    step += 1;
                }

                // Consume trailing zero root label if we hit byte 63 right at label end
                if !done && !malformed && rem_label == 0 {
                    if let Some((next_p, raw_b)) = read_u8(qp, data_end) {
                        if raw_b == 0 {
                            qp = next_p;
                            done = true;
                        }
                    }
                }

                let qtype = if done {
                    match read_be16(qp, data_end) {
                        Some((_, qt)) => qt,
                        None => 0,
                    }
                } else {
                    0
                };

                // RFC 8482 DNS ANY (qtype == 255) amplification shield
                if cfg.block_dns_any != 0 && qtype == 255 {
                    if let Some(st) = stats_opt.as_deref_mut() {
                        st.dns_any_drops = st.dns_any_drops.wrapping_add(1);
                    }
                    unsafe {
                        emit_l7_event(
                            &cfg,
                            stats_opt.as_deref_mut(),
                            now_ns,
                            family,
                            proto,
                            src_v4,
                            dst_v4,
                            src_ip6_ptr,
                            data_end,
                            src_port,
                            dst_port,
                            qtype,
                            pkt_len_u16,
                            L7_EVT_DNS_ANY_DROP,
                            XDP_DROP as u8,
                            L7_REASON_DNS_ANY,
                            scratch,
                        );
                    }
                    return XDP_DROP;
                }

                // Domain blocklist lookup
                if out_len > 0 {
                    if let Some(reason) = unsafe { check_domain_blocklist(scratch, now_ns, pkt_len) }
                    {
                        if let Some(st) = stats_opt.as_deref_mut() {
                            st.dns_domain_drops = st.dns_domain_drops.wrapping_add(1);
                        }
                        unsafe {
                            emit_l7_event(
                                &cfg,
                                stats_opt.as_deref_mut(),
                                now_ns,
                                family,
                                proto,
                                src_v4,
                                dst_v4,
                                src_ip6_ptr,
                                data_end,
                                src_port,
                                dst_port,
                                qtype,
                                pkt_len_u16,
                                L7_EVT_DNS_DOMAIN_DROP,
                                XDP_DROP as u8,
                                reason,
                                scratch,
                            );
                        }
                        return XDP_DROP;
                    }
                }

                // DNS tunneling / exfiltration heuristic guard
                if cfg.block_dns_tunnel != 0
                    && ((cfg.dns_max_label_len > 0 && max_label >= cfg.dns_max_label_len)
                        || (cfg.dns_entropy_min > 0 && entropy_chars >= cfg.dns_entropy_min))
                {
                    if let Some(st) = stats_opt.as_deref_mut() {
                        st.dns_tunnel_drops = st.dns_tunnel_drops.wrapping_add(1);
                    }
                    unsafe {
                        emit_l7_event(
                            &cfg,
                            stats_opt.as_deref_mut(),
                            now_ns,
                            family,
                            proto,
                            src_v4,
                            dst_v4,
                            src_ip6_ptr,
                            data_end,
                            src_port,
                            dst_port,
                            qtype,
                            pkt_len_u16,
                            L7_EVT_DNS_TUNNEL_DROP,
                            XDP_DROP as u8,
                            L7_REASON_DNS_TUNNEL,
                            scratch,
                        );
                    }
                    return XDP_DROP;
                }

                if out_len > 0 {
                    unsafe {
                        emit_l7_event(
                            &cfg,
                            stats_opt.as_deref_mut(),
                            now_ns,
                            family,
                            proto,
                            src_v4,
                            dst_v4,
                            src_ip6_ptr,
                            data_end,
                            src_port,
                            dst_port,
                            qtype,
                            pkt_len_u16,
                            L7_EVT_DNS_QUERY,
                            XDP_PASS as u8,
                            0,
                            scratch,
                        );
                    }
                }
            }
        }
        return finish_pass(stats_opt);
    }

    // 2. TCP L7 Inspection: TLS ClientHello SNI + HTTP/1.x Method Telemetry
    if proto == IPPROTO_TCP {
        if l7_ptr.wrapping_add(6) <= data_end {
            let b0 = unsafe { ptr::read_unaligned(l7_ptr) };
            let b1 = unsafe { ptr::read_unaligned(l7_ptr.wrapping_add(1)) };
            let b2 = unsafe { ptr::read_unaligned(l7_ptr.wrapping_add(2)) };
            let hs_type = unsafe { ptr::read_unaligned(l7_ptr.wrapping_add(5)) };

            // TLS Handshake record (0x16 0x03 0x01..0x04) & ClientHello (0x01)
            if b0 == 0x16 && b1 == 0x03 && (b2 >= 0x01 && b2 <= 0x04) && hs_type == 0x01 {
                if let Some(st) = stats_opt.as_deref_mut() {
                    st.tls_client_hellos = st.tls_client_hellos.wrapping_add(1);
                }

                // Skip 5B TLS record header + 4B handshake header + 2B client version + 32B random = 43B
                if let Some(mut tp) = advance_bounded(l7_ptr, data_end, 43) {
                    if let Some((p1, sid_len)) = read_u8(tp, data_end) {
                        if sid_len <= 32 {
                            if let Some(p2) = advance_bounded(p1, data_end, sid_len as usize) {
                                tp = p2;
                                if let Some((p3, cs_len)) = read_be16(tp, data_end) {
                                    if cs_len >= 2 && cs_len <= 512 {
                                        if let Some(p4) = advance_bounded(p3, data_end, cs_len as usize) {
                                            if let Some((p5, comp_len)) = read_u8(p4, data_end) {
                                                if comp_len >= 1 && comp_len <= 32 {
                                                    if let Some(p6) = advance_bounded(p5, data_end, comp_len as usize) {
                                                        if let Some((mut ep, ext_total)) = read_be16(p6, data_end) {
                                                            let mut rem_ext = if ext_total > 1024 { 1024 } else { ext_total } as usize;
                                                            let mut ext_idx = 0u8;
                                                            while ext_idx < 8 && rem_ext >= 4 {
                                                                let (ep1, etype) = match read_be16(ep, data_end) {
                                                                    Some(v) => v,
                                                                    None => break,
                                                                };
                                                                let (ep2, elen) = match read_be16(ep1, data_end) {
                                                                    Some(v) => v,
                                                                    None => break,
                                                                };
                                                                rem_ext = rem_ext.saturating_sub(4);
                                                                if elen as usize > rem_ext || elen > 512 {
                                                                    break;
                                                                }
                                                                if etype == 0x0000 && elen >= 5 {
                                                                    // SNI extension: list_len (2B), name_type (1B == 0), name_len (2B)
                                                                    if let Some((sp1, _list_len)) = read_be16(ep2, data_end) {
                                                                        if let Some((sp2, name_type)) = read_u8(sp1, data_end) {
                                                                            if name_type == 0 {
                                                                                if let Some((sp3, name_len)) = read_be16(sp2, data_end) {
                                                                                    let scratch = unsafe {
                                                                                        bpf_map_lookup_elem(
                                                                                            &raw const l7_scratch_map,
                                                                                            (&raw const zero) as *const c_void,
                                                                                        )
                                                                                    } as *mut u8;
                                                                                    if !scratch.is_null() && name_len > 0 {
                                                                                        unsafe { zero_domain_scratch(scratch) };
                                                                                        let capped_len = if name_len > 63 { 63u8 } else { name_len as u8 };
                                                                                        let mut np = sp3;
                                                                                        let mut k = 0u8;
                                                                                        while k < capped_len && k < 63 {
                                                                                            if let Some((next_np, ch)) = read_u8(np, data_end) {
                                                                                                unsafe {
                                                                                                    ptr::write_unaligned(
                                                                                                        scratch.add(k as usize),
                                                                                                        ascii_lower(ch),
                                                                                                    );
                                                                                                }
                                                                                                np = next_np;
                                                                                            } else {
                                                                                                break;
                                                                                            }
                                                                                            k += 1;
                                                                                        }
                                                                                        if k > 0 {
                                                                                            if let Some(reason) = unsafe {
                                                                                                check_domain_blocklist(scratch, now_ns, pkt_len)
                                                                                            } {
                                                                                                if let Some(st) = stats_opt.as_deref_mut() {
                                                                                                    st.tls_sni_drops = st.tls_sni_drops.wrapping_add(1);
                                                                                                }
                                                                                                unsafe {
                                                                                                    emit_l7_event(
                                                                                                        &cfg,
                                                                                                        stats_opt.as_deref_mut(),
                                                                                                        now_ns,
                                                                                                        family,
                                                                                                        proto,
                                                                                                        src_v4,
                                                                                                        dst_v4,
                                                                                                        src_ip6_ptr,
                                                                                                        data_end,
                                                                                                        src_port,
                                                                                                        dst_port,
                                                                                                        0,
                                                                                                        pkt_len_u16,
                                                                                                        L7_EVT_TLS_SNI_DROP,
                                                                                                        XDP_DROP as u8,
                                                                                                        reason,
                                                                                                        scratch,
                                                                                                    );
                                                                                                }
                                                                                                return XDP_DROP;
                                                                                            }
                                                                                            unsafe {
                                                                                                emit_l7_event(
                                                                                                    &cfg,
                                                                                                    stats_opt.as_deref_mut(),
                                                                                                    now_ns,
                                                                                                    family,
                                                                                                    proto,
                                                                                                    src_v4,
                                                                                                    dst_v4,
                                                                                                    src_ip6_ptr,
                                                                                                    data_end,
                                                                                                    src_port,
                                                                                                    dst_port,
                                                                                                    0,
                                                                                                    pkt_len_u16,
                                                                                                    L7_EVT_TLS_CLIENT_HELLO,
                                                                                                    XDP_PASS as u8,
                                                                                                    0,
                                                                                                    scratch,
                                                                                                );
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    break;
                                                                }
                                                                ep = match advance_bounded(ep2, data_end, elen as usize) {
                                                                    Some(p) => p,
                                                                    None => break,
                                                                };
                                                                rem_ext = rem_ext.saturating_sub(elen as usize);
                                                                ext_idx += 1;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return finish_pass(stats_opt);
            }

            // Cleartext HTTP/1.x request method telemetry on common HTTP ports
            if dst_port == 80 || dst_port == 8080 || dst_port == 8000 {
                if let Some((_, m)) = read_be32(l7_ptr, data_end) {
                    if m == 0x47455420 /* "GET " */
                        || m == 0x504F5354 /* "POST" */
                        || m == 0x50555420 /* "PUT " */
                        || m == 0x48454144 /* "HEAD" */
                        || m == 0x44454C45 /* "DELE" */
                        || m == 0x4F505449 /* "OPTI" */
                        || m == 0x50415443 /* "PATC" */
                    {
                        if let Some(st) = stats_opt.as_deref_mut() {
                            st.http_requests = st.http_requests.wrapping_add(1);
                        }
                    }
                }
            }
        }
        return finish_pass(stats_opt);
    }

    // 3. QUIC v1 / v2 Long-Header Initial Packet Detection (UDP 443 / 8443)
    if proto == IPPROTO_UDP && (dst_port == 443 || src_port == 443 || dst_port == 8443 || src_port == 8443) {
        if l7_ptr.wrapping_add(5) <= data_end {
            let b0 = unsafe { ptr::read_unaligned(l7_ptr) };
            // Long Header bit (0x80) + Fixed bit (0x40) + Initial Packet Type (0x00) => (b0 & 0xF0) == 0xC0..0xCF
            if (b0 & 0xF0) == 0xC0 {
                if let Some((_, ver)) = read_be32(l7_ptr.wrapping_add(1), data_end) {
                    if ver == 0x00000001 || ver == 0x6b3343cf {
                        if let Some(st) = stats_opt.as_deref_mut() {
                            st.quic_initials = st.quic_initials.wrapping_add(1);
                        }
                        unsafe {
                            emit_l7_event(
                                &cfg,
                                stats_opt.as_deref_mut(),
                                now_ns,
                                family,
                                proto,
                                src_v4,
                                dst_v4,
                                src_ip6_ptr,
                                data_end,
                                src_port,
                                dst_port,
                                0,
                                pkt_len_u16,
                                L7_EVT_QUIC_INITIAL,
                                XDP_PASS as u8,
                                0,
                                ptr::null(),
                            );
                        }
                    }
                }
            }
        }
    }

    let _ = cur;
    finish_pass(stats_opt)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static _license: [u8; 4] = *b"GPL\0";

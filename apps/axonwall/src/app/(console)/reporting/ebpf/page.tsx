'use client';

import React, { useState, useEffect, useRef } from 'react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { PluginAwareLink } from '@/components/PluginAwareLink';
import Link from 'next/link';
import {
  Activity,
  Cpu,
  Layers,
  Network,
  HardDrive,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  Zap,
  Radio,
  Binary,
  Boxes,
  Search,
  Play,
  Pause,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ArrowUpRight,
  Copy,
  Check,
  FileCode,
  Eye,
  Gauge,
  GitBranch,
  Flame,
  Save,
  Sparkles,
  KeyRound,
  Trash2,
  FlaskConical,
} from 'lucide-react';
import {
  getNetworkInsightTelemetry,
  getHostRootkitAuditStatus,
  getEbpfOverviewTelemetry,
  manageBpfTokenProfileAction,
  manageXdpFastDropAction,
  setXdpSynLimitAction,
  toggleKernelBpfStatsAction,
  renderK3sBpfTokenManifestAction,
  getCurrentDesiredState,
  applyDesiredStateAction,
  type NetworkInsightTelemetry,
  type HostRootkitAuditApiResponse,
  type EbpfOverviewTelemetry,
} from '@/server/agent';
import { ObservabilityConfigSchema, type DesiredState } from '@axonwall/lib/schemas';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import {
  computeBpfProgramRuntimeDeltas,
  computeDataplaneRatePoint,
  computeSoftnetDeltas,
  type BpfProgramInventoryItem,
  type BpfProgramRuntimeDelta,
  type DataplaneRateSample,
  type KernelSoftnetTelemetry,
  type SoftnetCpuDelta,
  type XdpVerdictStats,
} from '@/lib/ebpf-telemetry';
import { EbpfDataplaneCharts } from '@/components/ebpf/EbpfDataplaneCharts';
import { EbpfFlowTopologyMap } from '@/components/ebpf/EbpfFlowTopologyMap';
import { EbpfKernelGraphVisualizer } from '@/components/ebpf/EbpfKernelGraphVisualizer';
import { EbpfKernelInventoryPanel } from '@/components/ebpf/EbpfKernelInventoryPanel';
import { EbpfRuntimeProfilerVisualizer } from '@/components/ebpf/EbpfRuntimeProfilerVisualizer';
import { EbpfSocketAndServiceVisualizer } from '@/components/ebpf/EbpfSocketAndServiceVisualizer';
import { EbpfXdpPipelineVisualizer } from '@/components/ebpf/EbpfXdpPipelineVisualizer';
import { EbpfCrossDutyVisualizer } from '@/components/ebpf/EbpfCrossDutyVisualizer';
import { EbpfLsmAndTokenVisualizer } from '@/components/ebpf/EbpfSecurityVisualizer';
import EbpfRustL7AndPacketLab from '@/components/ebpf/EbpfRustL7AndPacketLab';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

interface StreamPacket {
  index: number;
  timestamp: string;
  srcIp: string;
  srcPort: string;
  dstIp: string;
  dstPort: string;
  protocol: string;
  length: number;
  info: string;
}

interface EbpfProbeSpec {
  id: string;
  hook: string;
  domain: 'network' | 'filesystem' | 'k8s-container' | 'lsm-security' | 'coroot-apm';
  attachType: string;
  kernelSymbol: string;
  telemetryPillar: 'Metrics' | 'Logs' | 'Traces' | 'Metrics + Traces' | 'Logs + Enforcement' | 'Continuous Profiling';
  overheadNs: string;
  description: string;
  k8sUseCase: string;
}

const EBPF_PROBE_CATALOG: EbpfProbeSpec[] = [
  {
    id: 'xdp-flow-tracker',
    hook: 'SEC("xdp")',
    domain: 'network',
    attachType: 'Dual-Stack XDP Driver / Generic + 802.1Q/802.1ad VLAN',
    kernelSymbol: 'xdp_flow_tracker (flow_map + flow6_map + blocklist_map)',
    telemetryPillar: 'Metrics',
    overheadNs: '~18 ns/pkt',
    description:
      'Peels up to 2 layers of 802.1Q/802.1ad QinQ VLAN tags and parses dual-stack IPv4/IPv6 + TCP/UDP/ICMP headers at the NIC driver ring before sk_buff allocation, updating LRU 5-tuple flow maps, TCP SYN/RST flags, and enforcing monotonic TTL-bounded XDP_DROP blocklists.',
    k8sUseCase:
      'Zero-overhead dual-stack node & pod ingress accounting, VLAN trunk visibility, and line-rate DDoS XDP_DROP filtering prior to netfilter.',
  },
  {
    id: 'xdp-rust-l7-guard',
    hook: 'SEC("xdp") [Rust #![no_std]]',
    domain: 'network',
    attachType: 'XDP Tail-Call Chain from xdp_flow_tracker',
    kernelSymbol: 'xdp_l7_guard (l7_domain_block_map + l7_events_rb)',
    telemetryPillar: 'Logs + Enforcement',
    overheadNs: '~24 ns/pkt',
    description:
      'Memory-safe panic-free Rust #![no_std] L7 packet guard invoked via bpf_tail_call: inspects DNS QNAME/ANY/tunneling heuristics, TLS ClientHello SNI, QUIC v1/v2 Initial, and HTTP/1.x methods with rate-limited ringbuf telemetry.',
    k8sUseCase:
      'Blocking malicious TLS SNI beacons and DNS ANY amplification or exfiltration tunnels right in the NIC RX ring before socket allocation.',
  },
  {
    id: 'coroot-l7-dissector',
    hook: 'SEC("tracepoint/syscalls/sys_enter_write")',
    domain: 'coroot-apm',
    attachType: 'Socket Syscall + SockOps',
    kernelSymbol: 'sys_enter_write / sys_exit_read / tcp_sendmsg',
    telemetryPillar: 'Metrics + Traces',
    overheadNs: '~55 ns/msg',
    description:
      'Coroot-style L7 protocol parser inspecting socket payloads in-kernel to compute RED metrics (Rate, Errors, Duration p50/p95/p99) for HTTP/1.1, HTTP/2, gRPC, Postgres, MySQL, Redis, Kafka, ClickHouse, and DNS.',
    k8sUseCase:
      'Instant per-endpoint HTTP 5xx error rates and database query latency histograms without sidecar proxies or SDKs.',
  },
  {
    id: 'coroot-tls-uprobes',
    hook: 'SEC("uprobe/SSL_write") / SEC("uprobe/crypto_tls")',
    domain: 'coroot-apm',
    attachType: 'User-Space TLS Uprobe (Opt-In)',
    kernelSymbol: 'libssl.so:SSL_read/SSL_write & Go crypto/tls.(*Conn).Write',
    telemetryPillar: 'Traces',
    overheadNs: '~190 ns/call',
    description:
      'Captures cleartext L7 request/response headers before encryption and after decryption in OpenSSL, GnuTLS, Rustls, and Go standard library TLS connections.',
    k8sUseCase:
      'Observing mTLS service-to-service gRPC/REST calls and external HTTPS API latency without terminating TLS or injecting CA certs.',
  },
  {
    id: 'coroot-cpu-io-profiler',
    hook: 'SEC("perf_event")',
    domain: 'coroot-apm',
    attachType: '99 Hz Hardware PMU Timer + Stack Trace Map',
    kernelSymbol: 'bpf_get_stackid (BPF_MAP_TYPE_STACK_TRACE)',
    telemetryPillar: 'Continuous Profiling',
    overheadNs: '~0.4% CPU @ 99Hz',
    description:
      'Samples kernel and user-space call stacks at 99 Hz per container cgroup, symbolizing Go, Rust, C/C++, Python, Node.js, and JVM frames into interactive FlameGraphs.',
    k8sUseCase:
      'Identifying exact functions causing CPU spikes, mutex lock contention, or synchronous disk I/O waits in production pods.',
  },
  {
    id: 'tcp-connect-trace',
    hook: 'SEC("kprobe/tcp_v4_connect")',
    domain: 'k8s-container',
    attachType: 'CO-RE Kprobe + SockOps',
    kernelSymbol: 'tcp_v4_connect / inet_csk_accept',
    telemetryPillar: 'Metrics + Traces',
    overheadNs: '~45 ns/call',
    description:
      'Captures every container outbound TCP handshake and inbound accept, correlating pid, cgroup_id, network namespace inode, SYN-to-ESTABLISHED RTT, and destination service endpoint.',
    k8sUseCase:
      'Builds the Coroot Service Dependency Map automatically and detects upstream connection timeouts.',
  },
  {
    id: 'tcp-retransmit',
    hook: 'SEC("tracepoint/tcp/tcp_retransmit_skb")',
    domain: 'network',
    attachType: 'Raw Tracepoint',
    kernelSymbol: 'tcp_retransmit_skb',
    telemetryPillar: 'Traces',
    overheadNs: '~30 ns/event',
    description:
      'Fires only when the kernel TCP stack retransmits a segment, recording socket state, congestion window (snd_cwnd), srtt_us, and pod cgroup identity.',
    k8sUseCase:
      'Pinpointing MTU blackholes, Flannel/WireGuard CNI overlay packet loss, and noisy-neighbor NIC queue drops in K3s.',
  },
  {
    id: 'dns-socket-filter',
    hook: 'SEC("cgroup_skb/egress")',
    domain: 'k8s-container',
    attachType: 'Cgroup v2 eBPF Socket Filter',
    kernelSymbol: 'cgroup_skb_dns_dissect',
    telemetryPillar: 'Logs',
    overheadNs: '~35 ns/pkt',
    description:
      'Inspects UDP/TCP port 53 traffic per container cgroup, extracting DNS query names, response codes (NXDOMAIN, SERVFAIL), and CoreDNS response latency.',
    k8sUseCase:
      'Diagnosing K3s ndots:5 lookup amplification, CoreDNS tail latency, and split-horizon RPZ sinkhole hits.',
  },
  {
    id: 'vfs-io-latency',
    hook: 'SEC("fentry/vfs_read") / SEC("fexit/vfs_write")',
    domain: 'filesystem',
    attachType: 'BTF fentry / fexit Trampoline',
    kernelSymbol: 'vfs_read / vfs_write / vfs_fsync',
    telemetryPillar: 'Metrics + Traces',
    overheadNs: '~28 ns/op',
    description:
      'Measures VFS read/write/fsync latency histograms, file path, device major:minor (s_dev), inode (i_ino), and byte counts per container cgroup without strace overhead.',
    k8sUseCase:
      'Detecting slow OpenEBS ZFS-LocalPV or Mayastor PVC writes, SQLite/etcd fsync stalls, and unexpected config file reads.',
  },
  {
    id: 'lsm-socket-bind',
    hook: 'SEC("lsm/socket_bind")',
    domain: 'lsm-security',
    attachType: 'BPF-LSM MAC Hook',
    kernelSymbol: 'bpf_lsm_socket_bind (copyfail_guard)',
    telemetryPillar: 'Logs + Enforcement',
    overheadNs: '~25 ns/bind',
    description:
      'Verifies unspoofable task->mm->exe_file (s_dev, i_ino) identity on socket binds and blocks untrusted AF_ALG "aead" sockets (Copy Fail CVE-2026-31431) via 64 KB ring buffer.',
    k8sUseCase:
      'Preventing container kernel crypto socket exploitation and auditing unauthorized port binds inside K3s pods.',
  },
  {
    id: 'lsm-bpf-token-create',
    hook: 'SEC("lsm/bpf_token_create") / SEC("lsm/bpf_token_cmd")',
    domain: 'lsm-security',
    attachType: 'Linux 6.9+ BPF_TOKEN Ring-0 Mediator',
    kernelSymbol: 'lsm_bpf_token_create / lsm_bpf_token_cmd',
    telemetryPillar: 'Logs + Enforcement',
    overheadNs: '~20 ns/cmd',
    description:
      'Mediates Linux 6.9+ bpffs delegation inside unprivileged User Namespaces (CLONE_NEWUSER): permits delegated XDP/TC/Socket/Cgroup networking eBPF while unconditionally vetoing kprobe, tracepoint, perf_event, tracing, struct_ops, and lsm program types (-EPERM) so bpf_probe_read_kernel() cannot read host RAM.',
    k8sUseCase:
      'Allowing rootless K3s hostUsers: false pods and unprivileged LXC containers to load packet filters without host CAP_BPF or Ring-0 escape risk.',
  },
];


interface RcaInspectionCheck {
  id: string;
  category: 'SLO & Availability' | 'CPU & Cgroup' | 'Memory & GC' | 'Network & CNI' | 'Storage & ZFS' | 'Security & LSM';
  title: string;
  target: string;
  status: 'OK' | 'WARNING' | 'CRITICAL' | 'UNKNOWN';
  metricReading: string;
  threshold: string;
  finding: string;
}


interface K8sTroubleshootingPlaybook {
  id: string;
  title: string;
  symptom: string;
  layer: string;
  ebpfHooks: string[];
  traditionalBlindSpot: string;
  ebpfAdvantage: string;
  diagnosticCommand: string;
  remediation: string;
}

const K8S_PLAYBOOKS: K8sTroubleshootingPlaybook[] = [
  {
    id: 'dns-latency',
    title: '1. Intermittent Pod DNS Timeouts & CoreDNS 5s Tail Latency',
    symptom: 'Microservices sporadically log EAI_AGAIN or 5000ms connection delays when calling internal cluster services.',
    layer: 'L4 UDP / Socket / Netfilter Conntrack',
    ebpfHooks: ['SEC("cgroup_skb/egress")', 'SEC("kprobe/nf_conntrack_in")', 'SEC("tracepoint/skb/kfree_skb")'],
    traditionalBlindSpot:
      'Application logs only show a generic DNS timeout after 5 seconds; tcpdump inside a distroless container is impossible without privileged ephemeral debug pods.',
    ebpfAdvantage:
      'eBPF traces UDP socket sendmsg/recvmsg per cgroup_id alongside kernel skb drop reasons (SKB_DROP_REASON_NETFILTER_DROP or conntrack table races) with zero container changes.',
    diagnosticCommand: `# Trace K3s pod DNS queries, response codes, and kernel skb drop reasons via Hubble & bpftool
hubble observe --protocol dns --verdict DROPPED,ERROR --last 25
bpftool map dump name flow_map | grep -B1 -A4 "dst_port: 53"`,
    remediation:
      'Enable NodeLocal DNSCache or tune net.core.rmem_max via Axonwall System Tunables, and verify Cilium socket-level LB bypasses per-packet UDP conntrack races.',
  },
  {
    id: 'tcp-retransmits',
    title: '2. Cross-Node Pod TCP Retransmissions & WireGuard Overlay Bottlenecks',
    symptom: 'gRPC streaming calls between K3s primary and HA secondary nodes suffer throughput drops and p99 latency spikes.',
    layer: 'L3/L4 TCP Stack & XDP Driver Ring',
    ebpfHooks: ['SEC("tracepoint/tcp/tcp_retransmit_skb")', 'SEC("xdp") (xdp_flow_tracker)', 'SEC("kprobe/tcp_rcv_established")'],
    traditionalBlindSpot:
      'Prometheus scrape metrics only show aggregate container_network_transmit_bytes_total, hiding per-socket cwnd collapses and PMTU fragmentation across encrypted CNI tunnels.',
    ebpfAdvantage:
      'Raw tracepoints on tcp_retransmit_skb correlate exact pod PID, cgroup path, TCP state, snd_cwnd, and smoothed RTT (srtt_us) in real time.',
    diagnosticCommand: `# Inspect live TCP flows, retransmission counters, and XDP flow_map entries
axonwallctl diag flows --proto tcp --sort retrans
hubble observe --type trace:sock --protocol tcp --from-namespace vow-system`,
    remediation:
      'Ensure K3s flannel-wireguard or Cilium WireGuard MTU is clamped to 1420 bytes (or 1360 bytes when nested over Rosenpass PQ-KEM WAN links) via MSS clamping.',
  },
  {
    id: 'vfs-storage-stalls',
    title: '3. Container Filesystem I/O Stalls & Database fsync Tail Latency',
    symptom: 'PostgreSQL (Kubegres), etcd, or ClickHouse pods report slow WAL commits or readiness probe failures under load.',
    layer: 'VFS / ZFS ARC & ZIL / Block I/O',
    ebpfHooks: ['SEC("fentry/vfs_write")', 'SEC("fexit/vfs_fsync")', 'SEC("kprobe/zio_execute")'],
    traditionalBlindSpot:
      'iostat only shows whole-disk device utilization on the host, making it impossible to tell which container or PVC is saturating synchronous ZIL writes.',
    ebpfAdvantage:
      'BTF-enabled fentry/fexit probes attribute every vfs_write and vfs_fsync latency bucket directly to the originating container cgroup_id, file descriptor name, and ZFS dataset.',
    diagnosticCommand: `# Attribute VFS write & fsync latency to K3s pods and OpenEBS ZFS-LocalPV datasets
axonwallctl storage iolatency --by-cgroup --top 10
zfs get sync,logbias,recordsize,compression tank/openebs`,
    remediation:
      'Isolate high-churn temp logs onto emptyDir (tmpfs) or apply per-PVC ZFS dataset IOPS/bandwidth quotas in Storage > Datasets & Zvols.',
  },
  {
    id: 'container-security-escape',
    title: '4. Unauthorized Container Binary Execution, Socket Bind & eBPF Tampering',
    symptom: 'A compromised workload attempts to execute an unverified binary, bind an AF_ALG kernel crypto socket, or load a rogue eBPF program.',
    layer: 'Ring-0 BPF-LSM & Tetragon Process Lifecycle',
    ebpfHooks: ['SEC("lsm/socket_bind")', 'SEC("lsm/bpf")', 'SEC("lsm/uring_sqpoll")', 'SEC("kprobe/security_bprm_check")'],
    traditionalBlindSpot:
      'Auditd rules add heavy syscall overhead and only log after the syscall is invoked; attackers can spoof argv[0] or prctl(PR_SET_NAME) to masquerade as a benign worker.',
    ebpfAdvantage:
      'Axonwall CO-RE BPF-LSM inspects task->mm->exe_file->f_inode (s_dev, i_ino) in-kernel and returns -EPERM synchronously before execution or socket allocation completes.',
    diagnosticCommand: `# Stream real-time BPF-LSM ring-buffer denials and Tetragon process events
axonwallctl security lsm-events --follow
kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout --tail=20`,
    remediation:
      'Enforce BPF-LSM guards in Threat Defense > Rootkit & Kernel Hunter and apply a Tetragon TracingPolicy to SIGKILL pods executing binaries outside immutable image layers.',
  },
];

function EbpfObservabilityConsolePageContent() {
  const [activeTab, setActiveTab] = useState<
    | 'live-visuals'
    | 'rust-l7-lab'
    | 'pillars'
    | 'service-map-l7'
    | 'rca-inspections'
    | 'profiling'
    | 'containers'
    | 'k8s-troubleshooting'
    | 'bpf-tokens-crossduty'
  >('live-visuals');
  const [domainFilter, setDomainFilter] = useState<
    'all' | 'network' | 'filesystem' | 'k8s-container' | 'lsm-security' | 'coroot-apm'
  >('all');
  const [probeSearch, setProbeSearch] = useState('');
  const [selectedPlaybook, setSelectedPlaybook] = useState<string>(K8S_PLAYBOOKS[0].id);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // eBPF APM configuration toggles (backed by DesiredState.observability.ebpfApm)
  const [apmConfig, setApmConfig] = useState({
    enabled: true,
    serviceMapEnabled: true,
    l7ProtocolDissection: true,
    tlsUprobesEnabled: false,
    continuousProfilingEnabled: false,
    profilingSampleHz: 99,
    automatedRcaInspections: true,
    xdpDualStackVlanEnabled: true,
    zfsArcZilTelemetryEnabled: true,
  });
  const [savingConfig, setSavingConfig] = useState(false);
  // C-L5: typed banner — errors render red, not emerald. Main fixed the
  // same finding with an { ok, text } banner; this file uses main's shape.
  // The hook is kept for its fingerprint: the APM save below threads it
  // through applyDesiredStateAction (C-M8) instead of the hook's applyState.
  const [saveBanner, setSaveBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const { getFingerprint, refreshFingerprint } = useDesiredStateApply();

  // Live telemetry states
  const [insight, setInsight] = useState<NetworkInsightTelemetry | null>(null);
  const [rootkitStatus, setRootkitStatus] = useState<HostRootkitAuditApiResponse | null>(null);
  const [ebpfOverview, setEbpfOverview] = useState<EbpfOverviewTelemetry | null>(null);
  const [desiredState, setDesiredState] = useState<DesiredState | null>(null);
  const [loading, setLoading] = useState(true);
  const [autoRefreshPaused, setAutoRefreshPaused] = useState(false);
  const [tabHidden, setTabHidden] = useState(false);
  const [rateHistory, setRateHistory] = useState<DataplaneRateSample[]>([]);
  const [bpfProgramDeltas, setBpfProgramDeltas] = useState<BpfProgramRuntimeDelta[]>([]);
  const [bpfRuntimeHistory, setBpfRuntimeHistory] = useState<Array<Record<string, number | string>>>([]);
  const [topProgramSeries, setTopProgramSeries] = useState<Array<{ key: string; label: string; color: string }>>([]);
  const [softnetDeltas, setSoftnetDeltas] = useState<SoftnetCpuDelta[]>([]);
  const [togglingBpfStats, setTogglingBpfStats] = useState(false);
  const prevStatsRef = useRef<XdpVerdictStats | null>(null);
  const prevBpfProgsRef = useRef<BpfProgramInventoryItem[]>([]);
  const prevSoftnetRef = useRef<KernelSoftnetTelemetry | null>(null);
  const prevPollAtRef = useRef<number>(0);
  const synInitLoadedRef = useRef(false);
  const activeTabRef = useRef(activeTab);
  activeTabRef.current = activeTab;

  // Interactive Linux 6.9+ BPF_TOKEN, XDP Fast-Drop & K3s Manifest Workbench state
  const [tokenName, setTokenName] = useState('k3s-net-safe');
  const [tokenPreset, setTokenPreset] = useState<
    'network-dataplane' | 'socket-observability' | 'cgroup-microsegmentation'
  >('network-dataplane');
  const [tokenTarget, setTokenTarget] = useState('k3s-userns');
  const [xdpDropIp, setXdpDropIp] = useState('');
  const [xdpDropTtl, setXdpDropTtl] = useState(3600);
  const [synLimitPps, setSynLimitPps] = useState<number>(0);
  const [k3sPodName, setK3sPodName] = useState('ebpf-packet-sensor');
  const [k3sKind, setK3sKind] = useState<'Pod' | 'DaemonSet'>('DaemonSet');
  const [renderedK3sYaml, setRenderedK3sYaml] = useState<string>('');
  const [actionNotice, setActionNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Live SSE packet stream for real-time eBPF/NFLOG trace preview
  const [isStreaming, setIsStreaming] = useState(true);
  const [packets, setPackets] = useState<StreamPacket[]>([]);
  const [pps, setPps] = useState(0);
  const [streamNotice, setStreamNotice] = useState<string | null>(null);
  const ppsCounterRef = useRef(0);

  // Interactive overhead calculator state (pod count)
  const [clusterPodCount, setClusterPodCount] = useState(120);

  const applyOverviewTelemetry = (ovData: EbpfOverviewTelemetry) => {
    setEbpfOverview(ovData);
    if (!synInitLoadedRef.current && typeof ovData.dataplane?.synFloodLimitPps === 'number') {
      synInitLoadedRef.current = true;
      setSynLimitPps(ovData.dataplane.synFloodLimitPps);
    }
    if (!ovData.daemonDown) {
      const nowMs = Date.now();
      const timeLabel = new Date(nowMs).toLocaleTimeString();
      const curStats = ovData.dataplane.xdpStats;
      const curProgs = ovData.bpfInventory?.programs || [];
      const curSoftnet = ovData.softnet || null;
      const elapsedSec = prevPollAtRef.current > 0 ? (nowMs - prevPollAtRef.current) / 1000 : 0;

      if (prevStatsRef.current && elapsedSec > 0) {
        const point = computeDataplaneRatePoint(prevStatsRef.current, curStats, elapsedSec, timeLabel);
        setRateHistory((prev) => [...prev.slice(-39), point]);
      }

      const progDeltas = computeBpfProgramRuntimeDeltas(prevBpfProgsRef.current, curProgs, elapsedSec);
      setBpfProgramDeltas(progDeltas);

      if (prevBpfProgsRef.current.length > 0 && elapsedSec > 0.1) {
        const top5 = progDeltas.slice(0, 5);
        const palette = ['#10b981', '#38bdf8', '#f59e0b', '#a855f7', '#f43f5e'];
        const sampleRow: Record<string, number | string> = { time: timeLabel };
        for (const d of progDeltas.slice(0, 8)) {
          sampleRow[`prog_${d.id}`] = d.cpuUsPerSec;
        }
        setBpfRuntimeHistory((prev) => [...prev.slice(-39), sampleRow]);
        setTopProgramSeries(
          top5.map((d, i) => ({
            key: `prog_${d.id}`,
            label: `${d.name} (#${d.id})`,
            color: palette[i % palette.length],
          }))
        );
      }

      setSoftnetDeltas(computeSoftnetDeltas(prevSoftnetRef.current, curSoftnet, elapsedSec));

      prevStatsRef.current = curStats;
      prevBpfProgsRef.current = curProgs;
      prevSoftnetRef.current = curSoftnet;
      prevPollAtRef.current = nowMs;
    }
  };

  // Full refresh (mount + explicit manual Refresh button): loads config, rootkit, conntrack & fresh overview
  const fetchAllTelemetry = async (fresh = false) => {
    try {
      const [netData, rkData, ovData, stateData] = await Promise.all([
        getNetworkInsightTelemetry().catch(() => null),
        getHostRootkitAuditStatus().catch(() => null),
        getEbpfOverviewTelemetry(fresh ? { fresh: true } : undefined).catch(() => null),
        getCurrentDesiredState().catch(() => null),
      ]);
      if (netData) setInsight(netData);
      if (rkData) setRootkitStatus(rkData);
      if (ovData) applyOverviewTelemetry(ovData);
      if (stateData) {
        setDesiredState(stateData);
        if (stateData.observability?.ebpfApm) {
          setApmConfig({
            enabled: stateData.observability.ebpfApm.enabled ?? true,
            serviceMapEnabled: stateData.observability.ebpfApm.serviceMapEnabled ?? true,
            l7ProtocolDissection: stateData.observability.ebpfApm.l7ProtocolDissection ?? true,
            tlsUprobesEnabled: stateData.observability.ebpfApm.tlsUprobesEnabled ?? false,
            continuousProfilingEnabled: stateData.observability.ebpfApm.continuousProfilingEnabled ?? false,
            profilingSampleHz: stateData.observability.ebpfApm.profilingSampleHz ?? 99,
            automatedRcaInspections: stateData.observability.ebpfApm.automatedRcaInspections ?? true,
            xdpDualStackVlanEnabled: stateData.observability.ebpfApm.xdpDualStackVlanEnabled ?? true,
            zfsArcZilTelemetryEnabled: stateData.observability.ebpfApm.zfsArcZilTelemetryEnabled ?? true,
          });
        }
      }
    } finally {
      setLoading(false);
    }
  };

  // Lightweight periodic tick: single coalesced eBPF overview RPC (plus conntrack only on Pillars tab)
  const fetchLiveOverviewTick = async () => {
    const needInsight = activeTabRef.current === 'pillars';
    const [ovData, netData] = await Promise.all([
      getEbpfOverviewTelemetry().catch(() => null),
      needInsight ? getNetworkInsightTelemetry().catch(() => null) : Promise.resolve(null),
    ]);
    if (ovData) applyOverviewTelemetry(ovData);
    if (netData) setInsight(netData);
  };

  const handleCreateTokenProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await manageBpfTokenProfileAction({
        action: 'create',
        name: tokenName,
        preset: tokenPreset,
        workloadTarget: tokenTarget,
      });
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || 'Failed to mount delegated bpffs token profile.' });
      } else {
        setActionNotice({
          type: 'ok',
          text: `Mounted Linux 6.9+ bpffs token profile "${tokenName}" (${tokenPreset}) at /run/axonwall/bpffs-tokens/${tokenName}.`,
        });
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || 'Failed to mount delegated bpffs token profile.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleDeleteTokenProfile = async (name: string) => {
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await manageBpfTokenProfileAction({ action: 'delete', name });
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || 'Failed to delete token profile.' });
      } else {
        setActionNotice({ type: 'ok', text: `Unmounted and removed bpffs token profile "${name}".` });
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || 'Failed to delete token profile.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleXdpDrop = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!xdpDropIp.trim()) return;
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await manageXdpFastDropAction({
        action: 'block',
        ip: xdpDropIp.trim(),
        ttlSeconds: xdpDropTtl,
      });
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || 'Failed to program XDP_DROP entry.' });
      } else {
        setActionNotice({
          type: 'ok',
          text: `Programmed line-rate XDP_DROP for ${xdpDropIp.trim()} (TTL ${xdpDropTtl}s) into LRU BPF map.`,
        });
        setXdpDropIp('');
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || 'Failed to program XDP_DROP entry.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleQuickXdpDrop = async (ip: string) => {
    const clean = ip.trim();
    if (!clean) return;
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await manageXdpFastDropAction({
        action: 'block',
        ip: clean,
        ttlSeconds: xdpDropTtl || 3600,
      });
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || `Failed to program XDP_DROP for ${clean}.` });
      } else {
        setActionNotice({
          type: 'ok',
          text: `Programmed line-rate XDP_DROP for ${clean} (TTL ${xdpDropTtl || 3600}s) into kernel blocklist map.`,
        });
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || `Failed to program XDP_DROP for ${clean}.` });
    } finally {
      setActionBusy(false);
    }
  };

  const handleUpdateSynLimit = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await setXdpSynLimitAction(synLimitPps);
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || 'Failed to update XDP SYN-flood rate limit.' });
      } else {
        setSynLimitPps(res.maxSynPps);
        setActionNotice({
          type: 'ok',
          text:
            res.maxSynPps === 0
              ? 'Disabled XDP Ring-0 TCP SYN-flood rate limiter.'
              : `Configured XDP Ring-0 TCP SYN-flood shield at ${res.maxSynPps.toLocaleString()} PPS.`,
        });
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || 'Failed to update XDP SYN-flood rate limit.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleXdpUnblock = async (ip: string) => {
    setActionBusy(true);
    setActionNotice(null);
    try {
      const res = await manageXdpFastDropAction({ action: 'unblock', ip });
      if (!res.success) {
        setActionNotice({ type: 'err', text: res.error || 'Failed to remove XDP_DROP entry.' });
      } else {
        setActionNotice({ type: 'ok', text: `Removed ${ip} from XDP_DROP map.` });
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({ type: 'err', text: err?.message || 'Failed to remove XDP_DROP entry.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleToggleBpfStats = async (enabled: boolean) => {
    setTogglingBpfStats(true);
    setActionNotice(null);
    try {
      const res = await toggleKernelBpfStatsAction(enabled);
      if (!res.success) {
        setActionNotice({
          type: 'err',
          text: res.error || 'Failed to toggle kernel.bpf_stats_enabled sysctl.',
        });
      } else {
        setActionNotice({
          type: 'ok',
          text: res.statsEnabled
            ? 'Enabled kernel.bpf_stats_enabled=1 — live BPF ns/run runtime counters active.'
            : 'Disabled kernel.bpf_stats_enabled=0.',
        });
        await fetchAllTelemetry();
      }
    } catch (err: any) {
      setActionNotice({
        type: 'err',
        text: err?.message || 'Failed to toggle kernel.bpf_stats_enabled sysctl.',
      });
    } finally {
      setTogglingBpfStats(false);
    }
  };

  const handleRenderK3sYaml = async () => {
    setActionNotice(null);
    try {
      const res = await renderK3sBpfTokenManifestAction({
        name: k3sPodName,
        profileName: tokenName || 'k3s-net-safe',
        preset: tokenPreset,
        kind: k3sKind,
      });
      if (res.success) {
        setRenderedK3sYaml(res.manifestYaml);
      } else {
        // A failed render must not leave a stale manifest on screen.
        setRenderedK3sYaml('');
        setActionNotice({ type: 'err', text: res.error || 'Failed to render K3s BPF token manifest.' });
      }
    } catch (err: any) {
      setRenderedK3sYaml('');
      setActionNotice({ type: 'err', text: err?.message || 'Failed to render K3s BPF token manifest.' });
    }
  };

  const handleSaveApmConfig = async () => {
    if (!desiredState) return;
    setSavingConfig(true);
    setSaveBanner(null);
    try {
      // Only the APM toggles are being saved: preserve every loaded
      // observability sub-object exactly as loaded instead of inventing
      // defaults for absent ones. When no observability section was loaded,
      // the schema — the single source of truth for defaults — fills the
      // rest on parse (the server applies the same schema on save).
      const nextState: DesiredState = {
        ...desiredState,
        observability: desiredState.observability
          ? { ...desiredState.observability, ebpfApm: apmConfig }
          : ObservabilityConfigSchema.parse({ ebpfApm: apmConfig }),
      };
      // C-M8: thread the fingerprint this page loaded with through the
      // apply, so a concurrent save in another tab cannot be silently
      // reverted by this save.
      const fingerprint = getFingerprint();
      const rpc = await applyDesiredStateAction(
        nextState,
        120,
        fingerprint ? { expectedFingerprint: fingerprint } : undefined
      );
      if (!rpc.ok) {
        setSaveBanner({ ok: false, text: rpc.error });
        return;
      }
      setDesiredState(nextState);
      setSaveBanner({
        ok: true,
        text: rpc.result.message || 'Saved Axonwall eBPF APM & probe configuration to DesiredState.',
      });
      // The save rewrote the on-disk config, so the fingerprint captured
      // at mount is stale — refresh it for this page's next save.
      await refreshFingerprint();
      window.dispatchEvent(new Event('axonwall:status-refresh'));
    } catch (err: any) {
      setSaveBanner({ ok: false, text: err?.message || 'Failed to save eBPF APM configuration.' });
    } finally {
      setSavingConfig(false);
    }
  };

  useEffect(() => {
    void fetchAllTelemetry();
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onVis = () => setTabHidden(document.visibilityState === 'hidden');
    onVis();
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (autoRefreshPaused || tabHidden) return;
    const interval = setInterval(() => {
      void fetchLiveOverviewTick();
    }, 5000);
    return () => clearInterval(interval);
  }, [autoRefreshPaused, tabHidden]);

  useEffect(() => {
    const timer = setInterval(() => {
      setPps(ppsCounterRef.current);
      ppsCounterRef.current = 0;
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const sseTabActive = activeTab === 'live-visuals' || activeTab === 'pillars';

  useEffect(() => {
    if (!isStreaming || tabHidden || !sseTabActive) return;

    setStreamNotice(null);
    const sse = new EventSource('/api/v1/events/packets');

    sse.addEventListener('packet', (event) => {
      try {
        const pkt = JSON.parse(event.data) as StreamPacket;
        ppsCounterRef.current++;
        setPackets((prev) => [pkt, ...prev.slice(0, 39)]);
      } catch {}
    });

    sse.addEventListener('error', (event) => {
      const data = (event as MessageEvent).data;
      if (!data) return;
      try {
        const parsed = JSON.parse(data || '{}');
        setStreamNotice(parsed.error || 'Daemon packet stream offline in standalone preview.');
      } catch {
        setStreamNotice('Daemon packet stream offline in standalone preview.');
      }
      sse.close();
      setIsStreaming(false);
    });

    return () => {
      sse.close();
    };
  }, [isStreaming, tabHidden, sseTabActive]);

  const copyCode = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const filteredProbes = EBPF_PROBE_CATALOG.filter((p) => {
    if (domainFilter !== 'all' && p.domain !== domainFilter) return false;
    if (!probeSearch.trim()) return true;
    const q = probeSearch.toLowerCase();
    return (
      p.hook.toLowerCase().includes(q) ||
      p.kernelSymbol.toLowerCase().includes(q) ||
      p.description.toLowerCase().includes(q) ||
      p.k8sUseCase.toLowerCase().includes(q)
    );
  });

  // Resource impact calculations for the interactive estimator
  const sidecarRamMb = clusterPodCount * 180; // ~180 MB per Envoy + OTel/logging sidecar per pod
  const ebpfRamMb = 48 + (apmConfig.continuousProfilingEnabled ? 16 : 0) + (apmConfig.tlsUprobesEnabled ? 12 : 0);
  const sidecarCpuMillicores = clusterPodCount * 110;
  const ebpfCpuMillicores = Math.max(
    80,
    Math.round(
      clusterPodCount *
        (4.5 + (apmConfig.continuousProfilingEnabled ? 2.0 : 0) + (apmConfig.tlsUprobesEnabled ? 1.5 : 0))
    )
  );

  const activePlaybook = K8S_PLAYBOOKS.find((p) => p.id === selectedPlaybook) || K8S_PLAYBOOKS[0];
  const lsmHooksCount = ebpfOverview?.bpfLsm?.attachedHooks?.length ?? rootkitStatus?.bpfLsmAttachedHooks?.length;
  const lsmDenials = rootkitStatus?.bpfLsmDenialEvents ?? [];
  const lsmEventDenials = (ebpfOverview?.bpfLsm?.recentEvents || []).filter((e) => e.blocked).length;
  const effectiveLsmDenialsCount = Math.max(
    lsmDenials.length,
    ebpfOverview?.bpfLsm?.denialEventsCount ?? 0,
    lsmEventDenials
  );
  const flows = insight?.flows ?? [];
  const kRca = ebpfOverview?.kernelRca;
  const daemonOnline = Boolean(ebpfOverview && !ebpfOverview.daemonDown);

  // Automated RCA Inspections derived from live host, kernel proc/cgroup & K3s telemetry
  const rcaChecks: RcaInspectionCheck[] = [
    {
      id: 'slo-availability',
      category: 'SLO & Availability',
      title: 'L7 Service Endpoint Error Budget (HTTP / gRPC 5xx)',
      target: 'All K3s & Appliance Services',
      status: 'UNKNOWN',
      metricReading: 'No daemon telemetry',
      threshold: '< 1.0% error rate',
      finding: 'No L7 error-rate telemetry is exposed by the daemon, so this check cannot be evaluated.',
    },
    kRca?.cgroupCpu?.available && daemonOnline
      ? {
          id: 'cpu-cgroup-throttle',
          category: 'CPU & Cgroup',
          title: 'Container Cgroup CFS Quota Throttling Audit',
          target: kRca.cgroupCpu.sourcePath || 'Host cgroup v2 cpu.stat',
          status: kRca.cgroupCpu.throttleRatioPct < 5.0 ? 'OK' : 'WARNING',
          metricReading: `${kRca.cgroupCpu.throttleRatioPct.toFixed(2)}% (${kRca.cgroupCpu.nrThrottled.toLocaleString()}/${kRca.cgroupCpu.nrPeriods.toLocaleString()})`,
          threshold: '< 5.0% nr_throttled',
          finding:
            kRca.cgroupCpu.throttleRatioPct < 5.0
              ? `Measured cgroup v2 CFS throttle ratio is within healthy bounds (${Math.round(kRca.cgroupCpu.throttledUsec / 1000).toLocaleString()} ms total throttled).`
              : `Elevated cgroup CFS CPU throttling detected (${kRca.cgroupCpu.throttleRatioPct.toFixed(2)}% >= 5.0%); inspect pod CPU limits.`,
        }
      : {
          id: 'cpu-cgroup-throttle',
          category: 'CPU & Cgroup',
          title: 'Container Cgroup CFS Quota Throttling Audit',
          target: ebpfOverview?.k3s?.serviceActive ? 'K3s Pods (active)' : 'Host SystemdSlices',
          status: 'UNKNOWN',
          metricReading: 'No daemon telemetry',
          threshold: '< 5.0% nr_throttled',
          finding: 'No cgroup throttling telemetry is exposed by the daemon, so this check cannot be evaluated.',
        },
    kRca?.memory?.available && daemonOnline
      ? {
          id: 'mem-oom-gc',
          category: 'Memory & GC',
          title: 'Kernel OOMKiller & VM/PSI Allocation Pressure',
          target: '/proc/vmstat + /proc/pressure/memory',
          status:
            kRca.memory.oomKillCount > 0
              ? 'CRITICAL'
              : kRca.memory.psiAvailable && kRca.memory.psiFullAvg10 >= 10
                ? 'WARNING'
                : 'OK',
          metricReading: `${kRca.memory.oomKillCount} OOM • ${kRca.memory.allocStalls.toLocaleString()} stalls${
            kRca.memory.psiAvailable ? ` • PSI ${kRca.memory.psiSomeAvg10.toFixed(2)}%` : ''
          }`,
          threshold: '0 OOM events',
          finding:
            kRca.memory.oomKillCount > 0
              ? `Kernel reported ${kRca.memory.oomKillCount} OOM kill(s) and ${kRca.memory.majorPageFaults.toLocaleString()} major page faults.`
              : `Zero kernel OOM kills measured (${kRca.memory.majorPageFaults.toLocaleString()} major faults, ${kRca.memory.allocStalls.toLocaleString()} direct reclaim stalls).`,
        }
      : {
          id: 'mem-oom-gc',
          category: 'Memory & GC',
          title: 'Kernel OOMKiller & Go/JVM Allocation Pressure',
          target: 'mm_vmscan / oom_kill_process',
          status: 'UNKNOWN',
          metricReading: 'No daemon telemetry',
          threshold: '0 OOM events',
          finding: 'No OOM-kill telemetry is exposed by the daemon, so this check cannot be evaluated.',
        },
    kRca?.tcp?.available && daemonOnline
      ? {
          id: 'net-retrans-dns',
          category: 'Network & CNI',
          title: 'Kernel TCP Retransmissions & UDP Socket Errors',
          target: '/proc/net/snmp (Tcp + Udp)',
          status: kRca.tcp.retransmitRatioPct < 1.0 && kRca.udp.inErrors === 0 ? 'OK' : 'WARNING',
          metricReading: `${kRca.tcp.retransmitRatioPct.toFixed(3)}% retrans (${kRca.tcp.retransSegs.toLocaleString()}) • ${kRca.udp.inErrors} UDP err`,
          threshold: 'retrans < 1.0% • 0 UDP err',
          finding:
            kRca.tcp.retransmitRatioPct < 1.0 && kRca.udp.inErrors === 0
              ? `Healthy TCP segment delivery across ${kRca.tcp.currEstab} established sockets (${kRca.tcp.outSegs.toLocaleString()} segments out).`
              : `Network stress observed: ${kRca.tcp.retransmitRatioPct.toFixed(3)}% TCP retransmit rate and ${kRca.udp.inErrors} UDP receive error(s).`,
        }
      : {
          id: 'net-retrans-dns',
          category: 'Network & CNI',
          title: 'TCP Retransmissions & CoreDNS/Unbound Lookup Latency',
          target: 'tcp_retransmit_skb & UDP:53',
          status: 'UNKNOWN',
          metricReading: 'No daemon telemetry',
          threshold: 'p99 < 25ms • retrans < 1%',
          finding: 'No TCP retransmit or DNS latency telemetry is exposed by the daemon, so this check cannot be evaluated.',
        },
    {
      id: 'storage-vfs-zfs',
      category: 'Storage & ZFS',
      title: 'VFS / OpenEBS ZFS-LocalPV fsync Tail Latency',
      target: 'fexit/vfs_fsync & zio_execute',
      status: 'UNKNOWN',
      metricReading: 'No daemon telemetry',
      threshold: 'p99 < 15ms',
      finding: 'No VFS fsync latency telemetry is exposed by the daemon, so this check cannot be evaluated.',
    },
    {
      id: 'sec-bpf-lsm',
      category: 'Security & LSM',
      title: 'Ring-0 BPF-LSM Mandatory Access & Copy Fail Guard',
      target: 'lsm/socket_bind, lsm/bpf, lsm/uring_sqpoll',
      status: effectiveLsmDenialsCount > 0 ? 'WARNING' : 'OK',
      metricReading: `${effectiveLsmDenialsCount} blocked attempt(s)`,
      threshold: '0 untrusted syscalls',
      finding:
        effectiveLsmDenialsCount > 0
          ? `${effectiveLsmDenialsCount} unauthorized syscall(s) blocked with -EPERM by CO-RE BPF-LSM guard.`
          : 'All BPF_PROG_LOAD, io_uring, and AF_ALG socket binds match allowlisted (s_dev, i_ino) binaries.',
    },
  ];

  const rcaMeasuredChecks = rcaChecks.filter((c) => c.status !== 'UNKNOWN');
  const rcaPassedChecks = rcaMeasuredChecks.filter((c) => c.status === 'OK').length;
  const rcaUnmeasuredCount = rcaChecks.length - rcaMeasuredChecks.length;

  const rcaTelemetryChartData =
    daemonOnline && kRca
      ? [
          ...(kRca.tcp.available
            ? [{ check: 'TCP Retransmit %', value: Number(kRca.tcp.retransmitRatioPct.toFixed(3)), limit: 1.0 }]
            : []),
          ...(kRca.cgroupCpu.available
            ? [{ check: 'Cgroup Throttle %', value: Number(kRca.cgroupCpu.throttleRatioPct.toFixed(2)), limit: 5.0 }]
            : []),
          ...(kRca.memory.available && kRca.memory.psiAvailable
            ? [{ check: 'Memory PSI avg10 %', value: Number(kRca.memory.psiSomeAvg10.toFixed(2)), limit: 10.0 }]
            : []),
          { check: 'LSM Denials', value: effectiveLsmDenialsCount, limit: 1 },
        ]
      : [];

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-b border-slate-800/80 pb-6">
        <div className="space-y-2">
          <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
            <Cpu className="w-8 h-8 text-emerald-400" />
            eBPF Observability, Dataplane Topology &amp; K3s Diagnostics
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">
            Live Ring-0 XDP flow topology, per-CPU NIC queue load, kernel BPF program/map inventory, Linux 6.9+{' '}
            <code className="text-sky-300 font-mono">BPF_TOKEN</code> isolation, cross-duty KVM/K3s/OpenZFS telemetry,
            and deterministic kernel RCA checks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => void fetchAllTelemetry(true)}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-emerald-400' : 'text-slate-400'}`} />
            Refresh Telemetry
          </button>
          <button
            onClick={() => setAutoRefreshPaused((p) => !p)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-medium transition ${
              autoRefreshPaused
                ? 'bg-amber-950/40 border-amber-500/40 text-amber-300'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
            title="Automatically pauses when browser tab is hidden"
          >
            {autoRefreshPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            {autoRefreshPaused ? 'Resume Auto-Poll' : 'Pause Auto-Poll'}
          </button>
          <Link
            href="/system/plugins"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition"
          >
            Plugin Store (<code className="text-emerald-400 font-mono">coroot-ebpf-apm</code>)
          </Link>
          <PluginAwareLink
            pluginId="docs-portal"
            href="/docs/observability"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white shadow-lg shadow-emerald-950/50 transition"
          >
            Architecture Guide
            <ArrowUpRight className="w-3.5 h-3.5" />
          </PluginAwareLink>
        </div>
      </div>

      {/* eBPF Probe Guardrails & Feature Toggle Bar */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          <div>
            <div className="text-xs font-bold uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5" />
              Axonwall eBPF Sensor &amp; Overhead Guardrails (<code className="font-mono">observability.ebpfApm</code>)
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Core socket/VFS probes run continuously at &lt;0.8% CPU. Higher-overhead TLS uprobes and 99 Hz stack-trace
              profiling can be toggled on demand without restarting workloads.
            </p>
          </div>
          <button
            onClick={handleSaveApmConfig}
            disabled={savingConfig}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white transition shrink-0"
          >
            <Save className="w-3.5 h-3.5" />
            {savingConfig ? 'Saving...' : 'Save Probe Policy'}
          </button>
        </div>

        {saveBanner && (
          <div
            className={`px-3 py-2 rounded-lg border text-xs ${
              saveBanner.ok
                ? 'bg-emerald-950/50 border-emerald-500/30 text-emerald-300'
                : 'bg-rose-950/50 border-rose-500/40 text-rose-300'
            }`}
          >
            {saveBanner.text}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 pt-1">
          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-white">Service Dependency Map</div>
              <div className="text-[10px] text-slate-400">tcp_connect + cgroup graph</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.serviceMapEnabled}
              onChange={(e) => setApmConfig((c) => ({ ...c, serviceMapEnabled: e.target.checked }))}
              className="accent-emerald-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-white">L7 RED Dissectors</div>
              <div className="text-[10px] text-slate-400">HTTP/gRPC/SQL/Redis/Kafka</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.l7ProtocolDissection}
              onChange={(e) => setApmConfig((c) => ({ ...c, l7ProtocolDissection: e.target.checked }))}
              className="accent-emerald-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-white">Automated RCA Audits</div>
              <div className="text-[10px] text-slate-400">6 SLO &amp; bottleneck checks</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.automatedRcaInspections}
              onChange={(e) => setApmConfig((c) => ({ ...c, automatedRcaInspections: e.target.checked }))}
              className="accent-emerald-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-amber-500/30 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-amber-300">TLS Uprobes (Opt-In)</div>
              <div className="text-[10px] text-slate-400">OpenSSL &amp; Go crypto/tls</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.tlsUprobesEnabled}
              onChange={(e) => setApmConfig((c) => ({ ...c, tlsUprobesEnabled: e.target.checked }))}
              className="accent-amber-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-purple-500/30 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-purple-300">99Hz FlameGraph Profiler</div>
              <div className="text-[10px] text-slate-400">perf_event stack traces</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.continuousProfilingEnabled}
              onChange={(e) => setApmConfig((c) => ({ ...c, continuousProfilingEnabled: e.target.checked }))}
              className="accent-purple-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-sky-500/30 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-sky-300">Dual-Stack + VLAN XDP</div>
              <div className="text-[10px] text-slate-400">IPv4/IPv6 + 802.1Q/802.1ad</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.xdpDualStackVlanEnabled}
              onChange={(e) => setApmConfig((c) => ({ ...c, xdpDualStackVlanEnabled: e.target.checked }))}
              className="accent-sky-500 w-4 h-4"
            />
          </label>

          <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 border border-emerald-500/30 cursor-pointer">
            <div>
              <div className="text-xs font-semibold text-emerald-300">OpenZFS ARC/ZIL Kstats</div>
              <div className="text-[10px] text-slate-400">ARC/L2ARC hit % &amp; ZIL sync</div>
            </div>
            <input
              type="checkbox"
              checked={apmConfig.zfsArcZilTelemetryEnabled}
              onChange={(e) => setApmConfig((c) => ({ ...c, zfsArcZilTelemetryEnabled: e.target.checked }))}
              className="accent-emerald-500 w-4 h-4"
            />
          </label>
        </div>
      </div>

      {/* Live Kernel & Cluster Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>XDP &amp; Conntrack Flows</span>
            <Network className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-white">
            {(ebpfOverview?.dataplane.totalFlowCount ?? insight?.conntrackCount ?? flows.length).toLocaleString()}
            <span className="text-xs font-normal text-emerald-400 ml-2">XDP flows</span>
          </div>
          <p className="text-[11px] text-slate-400">
            Conntrack: {insight?.conntrackCount != null ? insight.conntrackCount.toLocaleString() : '—'} • L7 HTTP/gRPC rates not measured
          </p>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Axonwall Automated RCA Status</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-white">
            {rcaPassedChecks}/{rcaMeasuredChecks.length} measured checks passed
            <span className="text-xs font-normal text-amber-400 ml-2">
              {rcaUnmeasuredCount} not measured
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Measured from live BPF-LSM &amp; kernel SNMP/cgroup/vmstat telemetry
          </p>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>BPF-LSM Ring-Buffer Guard</span>
            <ShieldCheck className="w-4 h-4 text-sky-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-white">
            {lsmHooksCount ?? '—'} Hooks
            <span className="text-xs font-normal text-sky-400 ml-2">
              {rootkitStatus?.bpfLsmGuardAttached || ebpfOverview?.bpfLsm?.attached
                ? 'Attached (CO-RE)'
                : ebpfOverview || rootkitStatus
                  ? 'Not confirmed attached'
                  : 'Unknown — no telemetry'}
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            <code className="text-slate-300">socket_bind</code>, <code className="text-slate-300">bpf</code>,{' '}
            <code className="text-slate-300">uring_sqpoll</code>, <code className="text-slate-300">bpf_token_*</code> •{' '}
            {effectiveLsmDenialsCount} denials
          </p>
        </div>

        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Kernel BPF Footprint</span>
            <Gauge className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {ebpfOverview?.bpfInventory?.available
              ? `${ebpfOverview.bpfInventory.totalPrograms} progs / ${ebpfOverview.bpfInventory.totalMaps} maps`
              : `~${ebpfRamMb} MB (est.)`}
          </div>
          <p className="text-[11px] text-slate-400">
            {ebpfOverview?.bpfInventory?.available
              ? `${Math.round(((ebpfOverview.bpfInventory.totalProgMemlockBytes + ebpfOverview.bpfInventory.totalMapMemlockBytes) / (1024 * 1024)) * 10) / 10} MiB kernel memlock`
              : `Sidecar savings estimate: ~${(sidecarRamMb / 1024).toFixed(1)} GB across ${clusterPodCount} pods`}
          </p>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        <button
          onClick={() => setActiveTab('live-visuals')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'live-visuals'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <Network className="w-4 h-4" />
          Live Dataplane &amp; Topology
        </button>
        <button
          onClick={() => setActiveTab('rust-l7-lab')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'rust-l7-lab'
              ? 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <FlaskConical className="w-4 h-4" />
          C + Rust L7 &amp; Packet Lab
        </button>
        <button
          onClick={() => setActiveTab('pillars')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'pillars'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <Activity className="w-4 h-4" />
          Metrics, Logs &amp; Traces
        </button>
        <button
          onClick={() => setActiveTab('service-map-l7')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'service-map-l7'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <GitBranch className="w-4 h-4" />
          Service Map &amp; L7 RED
        </button>
        <button
          onClick={() => setActiveTab('rca-inspections')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'rca-inspections'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <CheckCircle2 className="w-4 h-4" />
          Automated RCA &amp; SLO
        </button>
        <button
          onClick={() => setActiveTab('profiling')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'profiling'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <Flame className="w-4 h-4" />
          Ring-0 Profiler &amp; SoftIRQ
        </button>
        <button
          onClick={() => setActiveTab('containers')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'containers'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <Layers className="w-4 h-4" />
          Kernel Inventory &amp; Probes ({EBPF_PROBE_CATALOG.length})
        </button>
        <button
          onClick={() => setActiveTab('k8s-troubleshooting')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'k8s-troubleshooting'
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <Boxes className="w-4 h-4" />
          K3s Diagnostics &amp; Bytecode
        </button>
        <button
          onClick={() => setActiveTab('bpf-tokens-crossduty')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
            activeTab === 'bpf-tokens-crossduty'
              ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
              : 'bg-slate-900/60 text-slate-400 hover:text-slate-200 border border-slate-800'
          }`}
        >
          <KeyRound className="w-4 h-4" />
          BPF Tokens &amp; Cross-Duty
        </button>
      </div>

      {/* TAB 0: LIVE XDP DATAPLANE CHARTS & INTERACTIVE FLOW TOPOLOGY */}
      {activeTab === 'live-visuals' && (
        <div className="space-y-6">
          {actionNotice && (
            <div
              className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
                actionNotice.type === 'ok'
                  ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
              }`}
            >
              <span>{actionNotice.text}</span>
              <button onClick={() => setActionNotice(null)} className="underline opacity-80">
                Dismiss
              </button>
            </div>
          )}

          <EbpfXdpPipelineVisualizer
            overview={ebpfOverview}
            latestRateSample={rateHistory[rateHistory.length - 1] ?? null}
            synLimitPps={synLimitPps}
          />

          <EbpfDataplaneCharts overview={ebpfOverview} rateHistory={rateHistory} />

          <EbpfFlowTopologyMap
            flows={ebpfOverview?.dataplane.topFlows || []}
            blockedIps={ebpfOverview?.dataplane.blockedIps || []}
            ssePackets={packets}
            daemonDown={Boolean(ebpfOverview?.daemonDown)}
            onBlockIp={(ip) => void handleQuickXdpDrop(ip)}
          />
        </div>
      )}

      {/* TAB 0B: C FAST-PATH + RUST L7 XDP GUARD + INTERACTIVE BPF_PROG_TEST_RUN LAB */}
      {activeTab === 'rust-l7-lab' && (
        <EbpfRustL7AndPacketLab
          overview={ebpfOverview}
          onRefresh={() => fetchAllTelemetry(true)}
        />
      )}

      {/* TAB 1: THREE PILLARS & OVERHEAD */}
      {activeTab === 'pillars' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="px-2.5 py-1 rounded-md bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-bold">
                  Pillar 1 • Metrics
                </span>
                <Gauge className="w-5 h-5 text-emerald-400" />
              </div>
              <h3 className="text-base font-bold text-white">In-Kernel Golden Signals &amp; RED</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Instead of emitting millions of raw events to user space, eBPF programs aggregate counters and latency
                histograms directly inside <code className="text-emerald-300">BPF_MAP_TYPE_HASH</code> and{' '}
                <code className="text-emerald-300">BPF_MAP_TYPE_PERCPU_ARRAY</code> maps. User space scrapes summarized
                metrics every {desiredState?.observability?.metrics?.scrapeIntervalSeconds ?? 10}s into VictoriaMetrics
                and ClickHouse.
              </p>
              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[11px] font-mono text-slate-300">
                <div>• XDP L3/L4 packet &amp; byte counters (`flow_map`)</div>
                <div>• Axonwall L7 RED metrics (HTTP/gRPC/SQL/Redis/Kafka)</div>
                <div>• VFS / OpenEBS ZFS read/write/fsync histograms</div>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="px-2.5 py-1 rounded-md bg-sky-500/10 border border-sky-500/30 text-sky-400 text-xs font-bold">
                  Pillar 2 • Structured Logs
                </span>
                <Binary className="w-5 h-5 text-sky-400" />
              </div>
              <h3 className="text-base font-bold text-white">Zero-Copy Ring-Buffer &amp; Log Patterns</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                High-value security and network events stream via lockless{' '}
                <code className="text-sky-300">BPF_MAP_TYPE_RINGBUF</code> and <code className="text-sky-300">NFLOG</code>{' '}
                memory rings. Every record is enriched in-kernel with unspoofable{' '}
                <code className="text-slate-200">(s_dev, i_ino)</code> binary identity, PID, UID, cgroup ID, and
                protocol headers.
              </p>
              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[11px] font-mono text-slate-300">
                <div>• BPF-LSM denials (`socket_bind`, `bpf`, `uring_sqpoll`)</div>
                <div>• Container DNS queries &amp; NXDOMAIN/SERVFAIL responses</div>
                <div>• Cgroup-correlated container error log pattern clustering</div>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="px-2.5 py-1 rounded-md bg-purple-500/10 border border-purple-500/30 text-purple-400 text-xs font-bold">
                  Pillar 3 • Distributed Traces &amp; Profiles
                </span>
                <GitBranch className="w-5 h-5 text-purple-400" />
              </div>
              <h3 className="text-base font-bold text-white">Zero-Code Traces &amp; 99Hz FlameGraphs</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Trace requests across Go, Rust, Python, Java, and C++ containers without modifying a single line of
                application code. Socket-layer eBPF (<code className="text-purple-300">sock_ops</code>), TLS{' '}
                <code className="text-purple-300">uprobes</code>, and <code className="text-purple-300">perf_event</code>{' '}
                stack sampling correlate network spans with exact CPU/IO call stacks.
              </p>
              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[11px] font-mono text-slate-300">
                <div>• Auto-discovered Service Dependency Map via cgroup/netns</div>
                <div>• OpenSSL &amp; Go crypto/tls uprobe cleartext trace spans</div>
                <div>• 99 Hz kernel + userspace FlameGraph stack profiling</div>
              </div>
            </div>
          </div>

          {/* Interactive Resource Overhead Comparison */}
          <div className="p-6 rounded-xl bg-slate-900/70 border border-slate-800 space-y-5">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold text-white flex items-center gap-2">
                  <Zap className="w-5 h-5 text-emerald-400" />
                  Why eBPF? Traditional Sidecar Instrumentation vs. Kernel-Native Observability
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Conventional Kubernetes observability injects proxy/logging sidecars into every pod and requires
                  per-language SDK instrumentation. Adjust the pod slider to compare cluster resource consumption.
                </p>
                <p className="text-xs text-amber-300/80 mt-1">
                  All figures below are model estimates (assumed ~180 MB RAM and ~110 millicores per pod), not
                  measurements from this host.
                </p>
              </div>
              <div className="flex items-center gap-3 bg-slate-950/80 px-4 py-2.5 rounded-lg border border-slate-800">
                <label htmlFor="pod-slider" className="text-xs font-semibold text-slate-300 whitespace-nowrap">
                  Simulated K3s Pods: <span className="text-emerald-400 font-mono text-sm">{clusterPodCount}</span>
                </label>
                <input
                  id="pod-slider"
                  type="range"
                  min={10}
                  max={500}
                  step={10}
                  value={clusterPodCount}
                  onChange={(e) => setClusterPodCount(Number(e.target.value))}
                  className="w-36 accent-emerald-500 cursor-pointer"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl bg-red-950/20 border border-red-500/20 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-red-400">
                    Conventional Sidecars + App SDKs
                  </span>
                  <span className="text-xs font-mono text-red-300">High Overhead</span>
                </div>
                <div className="grid grid-cols-2 gap-3 pt-1">
                  <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80">
                    <div className="text-[11px] text-slate-400">Memory Tax — estimated ({clusterPodCount} pods)</div>
                    <div className="text-xl font-bold font-mono text-red-400">
                      ~{(sidecarRamMb / 1024).toFixed(1)} GB RAM
                    </div>
                    <div className="text-[10px] text-slate-500">~180 MB per pod (proxy + agent)</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80">
                    <div className="text-[11px] text-slate-400">CPU Serialization Tax (estimated)</div>
                    <div className="text-xl font-bold font-mono text-red-400">
                      ~{(sidecarCpuMillicores / 1000).toFixed(1)} vCPU
                    </div>
                    <div className="text-[10px] text-slate-500">4x user/kernel context switches</div>
                  </div>
                </div>
                <ul className="text-xs text-slate-400 space-y-1.5 pt-1">
                  <li>• Requires recompiling apps with language-specific OpenTelemetry SDKs</li>
                  <li>• Blind to C/C++/Rust static binaries, kernel drops, and ZFS/VFS stalls</li>
                  <li>• Sidecar lifecycle race conditions during pod startup and termination</li>
                </ul>
              </div>

              <div className="p-4 rounded-xl bg-emerald-950/20 border border-emerald-500/30 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold uppercase tracking-wider text-emerald-400">
                    Axonwall CO-RE eBPF + Coroot Node Agent
                  </span>
                  <span className="text-xs font-mono text-emerald-300">
                    Estimated saving: {((sidecarRamMb - ebpfRamMb) / 1024).toFixed(1)} GB RAM
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-3 pt-1">
                  <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80">
                    <div className="text-[11px] text-slate-400">Estimated Node BPF Map Footprint</div>
                    <div className="text-xl font-bold font-mono text-emerald-400">~{ebpfRamMb} MB RAM (estimated)</div>
                    <div className="text-[10px] text-slate-500">Shared per-node kernel maps &amp; ringbuf</div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80">
                    <div className="text-[11px] text-slate-400">In-Kernel JIT Execution (estimated)</div>
                    <div className="text-xl font-bold font-mono text-emerald-400">
                      ~{(ebpfCpuMillicores / 1000).toFixed(2)} vCPU
                    </div>
                    <div className="text-[10px] text-slate-500">Zero context switches on fast path</div>
                  </div>
                </div>
                <ul className="text-xs text-slate-300 space-y-1.5 pt-1">
                  <li>• Instant 100% visibility across all pods, VMs, LXC containers, and host daemons</li>
                  <li>• Captures L7 RED metrics, kernel drop reasons, TCP retransmits, and VFS latency</li>
                  <li>• Enforces preventive security (`BPF_LSM`) in the exact same kernel pass</li>
                </ul>
              </div>
            </div>
          </div>

          {/* Live Kernel Flow & Packet Telemetry Stream */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <Network className="w-4 h-4 text-emerald-400" />
                    Live Kernel Conntrack &amp; Socket Flows
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Sampled directly from kernel <code className="text-slate-300">nf_conntrack</code> and XDP flow state
                  </p>
                </div>
                <Link
                  href="/reporting/insight"
                  className="text-xs text-emerald-400 hover:text-emerald-300 font-medium inline-flex items-center gap-1"
                >
                  Full Insight <ArrowUpRight className="w-3.5 h-3.5" />
                </Link>
              </div>

              <div className="overflow-x-auto max-h-64">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] text-slate-400 uppercase border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-2">Proto</th>
                      <th className="py-2 px-2">Local Endpoint</th>
                      <th className="py-2 px-2">Peer Endpoint</th>
                      <th className="py-2 pl-2 text-right">Socket State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                    {flows.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-6 text-center text-slate-500 font-sans">
                          No active kernel conntrack flows returned in current poll window.
                        </td>
                      </tr>
                    ) : (
                      flows.slice(0, 8).map((f, idx) => (
                        <tr key={idx} className="hover:bg-slate-800/40">
                          <td className="py-2 pr-2 uppercase text-emerald-400 font-semibold">{f.protocol}</td>
                          <td className="py-2 px-2 text-slate-200">{f.srcIp}</td>
                          <td className="py-2 px-2 text-slate-300">{f.dstIp}</td>
                          <td className="py-2 pl-2 text-right">
                            <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px]">
                              {f.state}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-bold text-white flex items-center gap-2">
                    <Radio className="w-4 h-4 text-sky-400" />
                    Real-Time Kernel Packet Tap (<code className="font-mono text-xs text-sky-300">SSE</code>)
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Zero-disk ring buffer via <code className="text-slate-300">/api/v1/events/packets</code> • {pps} pkt/s
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setIsStreaming((s) => !s)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 transition"
                  >
                    {isStreaming ? <Pause className="w-3 h-3 text-amber-400" /> : <Play className="w-3 h-3 text-emerald-400" />}
                    {isStreaming ? 'Pause' : 'Resume'}
                  </button>
                  <Link
                    href="/reporting/flows"
                    className="text-xs text-sky-400 hover:text-sky-300 font-medium inline-flex items-center gap-1"
                  >
                    Flow Monitor <ArrowUpRight className="w-3.5 h-3.5" />
                  </Link>
                </div>
              </div>

              {streamNotice && (
                <div className="px-3 py-2 rounded-lg bg-amber-950/40 border border-amber-500/30 text-[11px] text-amber-300">
                  {streamNotice}
                </div>
              )}

              <div className="overflow-x-auto max-h-64">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] text-slate-400 uppercase border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-2">Time</th>
                      <th className="py-2 px-2">Proto</th>
                      <th className="py-2 px-2">Source -&gt; Destination</th>
                      <th className="py-2 pl-2">Dissector Info</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                    {packets.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-6 text-center text-slate-500 font-sans">
                          {isStreaming
                            ? 'Listening for live kernel packet events on /api/v1/events/packets...'
                            : 'Packet stream paused. Click Resume to attach to kernel tap.'}
                        </td>
                      </tr>
                    ) : (
                      packets.slice(0, 8).map((pkt, i) => (
                        <tr key={`${pkt.index}-${i}`} className="hover:bg-slate-800/40">
                          <td className="py-1.5 pr-2 text-slate-400">{pkt.timestamp}</td>
                          <td className="py-1.5 px-2 text-sky-400 font-semibold">{pkt.protocol}</td>
                          <td className="py-1.5 px-2 text-slate-200">
                            {pkt.srcIp}:{pkt.srcPort} -&gt; {pkt.dstIp}:{pkt.dstPort}
                          </td>
                          <td className="py-1.5 pl-2 text-slate-400 truncate max-w-[180px]">{pkt.info}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: KERNEL SOCKETS, HEATMAP MATRIX & L7 RED NOTE */}
      {activeTab === 'service-map-l7' && (
        <div className="space-y-6">
          {actionNotice && (
            <div
              className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
                actionNotice.type === 'ok'
                  ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
              }`}
            >
              <span>{actionNotice.text}</span>
              <button onClick={() => setActionNotice(null)} className="underline opacity-80">
                Dismiss
              </button>
            </div>
          )}

          <EbpfSocketAndServiceVisualizer
            sockets={ebpfOverview?.sockets}
            flows={ebpfOverview?.dataplane.topFlows || []}
            topPorts={ebpfOverview?.dataplane.topPorts || []}
            blockedIps={ebpfOverview?.dataplane.blockedIps || []}
            daemonDown={Boolean(ebpfOverview?.daemonDown)}
            onBlockIp={(ip) => void handleQuickXdpDrop(ip)}
          />

          {/* Honest L7 RED protocol probe capability note */}
          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-emerald-400" />
                In-Kernel Layer-7 Protocol Dissection &amp; RED Telemetry
              </h3>
              <span className="px-2.5 py-1 rounded-md bg-slate-950 border border-slate-800 text-slate-300 text-xs font-mono">
                {apmConfig.tlsUprobesEnabled ? 'TLS Uprobes Config: Enabled' : 'L3/L4 Kernel & XDP Telemetry Active'}
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Socket states and L3/L4 Source &times; Port flows above are measured live from{' '}
              <code className="font-mono text-slate-300">/proc/net/{'{tcp,tcp6,udp,udp6}'}</code> and XDP maps. Per-request L7 protocol dissection (HTTP/gRPC/SQL/Redis p50/p99 RED) requires external L7 uprobe streams and is not emitted directly by <code className="font-mono text-slate-300">axonwalld</code>.
            </p>
          </div>
        </div>
      )}

      {/* TAB 3: AUTOMATED ROOT-CAUSE ANALYSIS (RCA) & SLO INSPECTIONS */}
      {activeTab === 'rca-inspections' && (
        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2">
              <div>
                <h2 className="text-lg font-bold text-white flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  Axonwall Automated Root-Cause Analysis (RCA) &amp; SLO Audit Engine
                </h2>
                <p className="text-xs text-slate-400">
                  Evaluates 6 deterministic kernel and container telemetry checks across SLO availability, CPU CFS
                  throttling, OOM/PSI pressure, TCP/UDP kernel SNMP retransmissions, ZFS storage latency, and Ring-0
                  BPF-LSM security. Unmeasured checks stay honestly labeled <code className="font-mono">UNKNOWN</code>.
                </p>
              </div>
              <PluginAwareLink
                pluginId="ai-copilot"
                href="/ai"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-600/20 hover:bg-purple-600/30 border border-purple-500/30 text-xs font-semibold text-purple-300 transition"
              >
                <Sparkles className="w-3.5 h-3.5" />
                Escalate Findings to Eluvix AI Copilot
              </PluginAwareLink>
            </div>

            {rcaTelemetryChartData.length > 0 && (
              <div className="pt-2 border-t border-slate-800 space-y-2">
                <div className="text-xs font-semibold text-slate-300">
                  Live Measured Kernel Health Gauges (vs SLO Thresholds)
                </div>
                <div className="h-[175px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={rcaTelemetryChartData} layout="vertical" margin={{ left: 10, right: 16 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                      <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                      <YAxis type="category" dataKey="check" width={145} tick={{ fill: '#e2e8f0', fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          borderColor: '#334155',
                          borderRadius: '0.5rem',
                          fontSize: '12px',
                          color: '#f1f5f9',
                        }}
                      />
                      <Bar dataKey="value" name="Measured" radius={[0, 4, 4, 0]}>
                        {rcaTelemetryChartData.map((item) => (
                          <Cell
                            key={item.check}
                            fill={item.value >= item.limit ? '#f59e0b' : '#10b981'}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {rcaChecks.map((chk) => (
                <div
                  key={chk.id}
                  className={`p-4 rounded-xl border space-y-2 ${
                    chk.status === 'OK'
                      ? 'bg-slate-950/70 border-slate-800'
                      : chk.status === 'UNKNOWN'
                        ? 'bg-slate-950/70 border-slate-700'
                        : 'bg-amber-950/20 border-amber-500/40'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                      {chk.category} • {chk.target}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono ${
                        chk.status === 'OK'
                          ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                          : chk.status === 'UNKNOWN'
                            ? 'bg-slate-800 text-slate-400 border border-slate-700'
                            : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                      }`}
                    >
                      {chk.status}
                    </span>
                  </div>
                  <div className="text-sm font-bold text-white">{chk.title}</div>
                  <div className="flex items-center justify-between text-xs font-mono bg-slate-900/90 px-3 py-1.5 rounded border border-slate-800">
                    <span className={chk.status === 'UNKNOWN' ? 'text-slate-400' : 'text-emerald-300'}>
                      {chk.status === 'UNKNOWN' ? 'Not measured: ' : 'Measured: '}
                      {chk.metricReading}
                    </span>
                    <span className="text-slate-400">SLO Target: {chk.threshold}</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{chk.finding}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: RING-0 BPF RUNTIME PROFILER & PER-CPU SOFTIRQ */}
      {activeTab === 'profiling' && (
        <div className="space-y-6">
          {actionNotice && (
            <div
              className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
                actionNotice.type === 'ok'
                  ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
              }`}
            >
              <span>{actionNotice.text}</span>
              <button onClick={() => setActionNotice(null)} className="underline opacity-80">
                Dismiss
              </button>
            </div>
          )}

          <EbpfRuntimeProfilerVisualizer
            inventory={ebpfOverview?.bpfInventory}
            softnet={ebpfOverview?.softnet}
            programDeltas={bpfProgramDeltas}
            runtimeHistory={bpfRuntimeHistory}
            topProgramSeries={topProgramSeries}
            softnetDeltas={softnetDeltas}
            daemonDown={Boolean(ebpfOverview?.daemonDown)}
            togglingStats={togglingBpfStats}
            onToggleBpfStats={(enabled) => void handleToggleBpfStats(enabled)}
          />

          <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Flame className="w-4 h-4 text-amber-400" />
              User-Space Call-Stack FlameGraph (`BPF_MAP_TYPE_STACK_TRACE`)
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              In-kernel eBPF execution budgets and SoftIRQ pressure above are live from{' '}
              <code className="font-mono text-slate-300">sys_bpf</code> and{' '}
              <code className="font-mono text-slate-300">/proc/net/softnet_stat</code>. Continuous user-space DWARF/Go symbol stack sampling ({apmConfig.profilingSampleHz} Hz) is not streamed by <code className="font-mono text-slate-300">axonwalld</code> yet.
            </p>
          </div>
        </div>
      )}

      {/* TAB 5: KERNEL INVENTORY & CONTAINER NETWORK/FILESYSTEM PROBES */}
      {activeTab === 'containers' && (
        <div className="space-y-6">
          <EbpfKernelInventoryPanel
            inventory={ebpfOverview?.bpfInventory}
            daemonDown={Boolean(ebpfOverview?.daemonDown)}
          />

          <EbpfKernelGraphVisualizer
            inventory={ebpfOverview?.bpfInventory}
            daemonDown={Boolean(ebpfOverview?.daemonDown)}
          />

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center gap-2 text-emerald-400 font-bold text-sm">
                <Network className="w-4 h-4" />
                Container Network Call Tracking (L3/L4/L7 + TLS Uprobes)
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                When a container inside a K3s pod or LXC instance makes a network call, it executes inside a dedicated
                Linux <code className="text-emerald-300">cgroup v2</code> hierarchy and network namespace (
                <code className="text-emerald-300">netns</code>). Axonwall + Axonwall eBPF hooks call{' '}
                <code className="text-white font-mono">bpf_get_current_cgroup_id()</code> at socket creation, connect,
                and L7 read/write:
              </p>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                <div className="text-emerald-400">// Container-aware socket &amp; L7 RED correlation</div>
                <div>u64 cgroup_id = bpf_get_current_cgroup_id();</div>
                <div>u64 pid_tgid  = bpf_get_current_pid_tgid();</div>
                <div>// Map cgroup_id -&gt; K8s Namespace / Pod / Service</div>
                <div>// Dissect HTTP/gRPC/SQL/Redis/DNS + TCP RTT &amp; retransmits</div>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3">
              <div className="flex items-center gap-2 text-sky-400 font-bold text-sm">
                <HardDrive className="w-4 h-4" />
                Container Filesystem &amp; Storage I/O Tracking (VFS / ZFS)
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Every file open, read, write, and fsync passes through the Linux Virtual File System (VFS). Using BTF{' '}
                <code className="text-sky-300">fentry/fexit</code> trampolines and CO-RE{' '}
                <code className="text-sky-300">BPF_CORE_READ</code>, eBPF extracts the exact backing device{' '}
                <code className="text-white font-mono">s_dev = (MAJOR &lt;&lt; 20) | MINOR</code> and inode{' '}
                <code className="text-white font-mono">i_ino</code>:
              </p>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 space-y-1">
                <div className="text-sky-400">// Unspoofable executable &amp; VFS inode extraction</div>
                <div>struct inode *ino = BPF_CORE_READ(file, f_inode);</div>
                <div>u64 i_ino = BPF_CORE_READ(ino, i_ino);</div>
                <div>u32 s_dev = BPF_CORE_READ(ino, i_sb, s_dev);</div>
                <div>// Immune to symlink tricks, chroot, or mount-namespace aliasing</div>
              </div>
            </div>
          </div>

          {/* Filterable Probe Catalog */}
          <div className="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {(['all', 'coroot-apm', 'network', 'k8s-container', 'filesystem', 'lsm-security'] as const).map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setDomainFilter(cat)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold capitalize transition ${
                      domainFilter === cat
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                        : 'bg-slate-950 text-slate-400 hover:text-slate-200 border border-slate-800'
                    }`}
                  >
                    {cat === 'all' ? `All Hook Points (${EBPF_PROBE_CATALOG.length})` : cat.replace('-', ' ')}
                  </button>
                ))}
              </div>
              <div className="relative w-full sm:w-64">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={probeSearch}
                  onChange={(e) => setProbeSearch(e.target.value)}
                  placeholder="Filter hook or kernel symbol..."
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500/50"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] text-slate-400 uppercase border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 pr-3">eBPF Section / Hook</th>
                    <th className="py-2.5 px-3">Attach Mechanism</th>
                    <th className="py-2.5 px-3">Pillar</th>
                    <th className="py-2.5 px-3">Cost</th>
                    <th className="py-2.5 pl-3">Container &amp; Kubernetes Telemetry Insight</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredProbes.map((probe) => (
                    <tr key={probe.id} className="hover:bg-slate-800/30 align-top">
                      <td className="py-3 pr-3 font-mono text-emerald-400 font-semibold whitespace-nowrap">
                        <div>{probe.hook}</div>
                        <div className="text-[10px] text-slate-500 font-normal mt-0.5">{probe.kernelSymbol}</div>
                      </td>
                      <td className="py-3 px-3 text-slate-300 whitespace-nowrap">{probe.attachType}</td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-200 text-[11px]">
                          {probe.telemetryPillar}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono text-sky-400 whitespace-nowrap">{probe.overheadNs}</td>
                      <td className="py-3 pl-3 space-y-1">
                        <p className="text-slate-200 leading-relaxed">{probe.description}</p>
                        <p className="text-[11px] text-emerald-400/90">
                          <span className="font-semibold">K8s Troubleshooting:</span> {probe.k8sUseCase}
                        </p>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: KUBERNETES (K3S) TROUBLESHOOTING WORKBENCH & BYTECODE */}
      {activeTab === 'k8s-troubleshooting' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-4 space-y-2.5">
              <div className="text-xs font-bold uppercase tracking-wider text-slate-400 px-1">
                Select K8s Troubleshooting Scenario
              </div>
              {K8S_PLAYBOOKS.map((pb) => {
                const selected = pb.id === selectedPlaybook;
                return (
                  <button
                    key={pb.id}
                    onClick={() => setSelectedPlaybook(pb.id)}
                    className={`w-full text-left p-4 rounded-xl border transition space-y-1.5 ${
                      selected
                        ? 'bg-emerald-950/30 border-emerald-500/50 text-white'
                        : 'bg-slate-900/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="text-xs font-bold text-white leading-snug">{pb.title}</div>
                    <div className="text-[11px] text-slate-400 line-clamp-2">{pb.symptom}</div>
                    <div className="pt-1 flex flex-wrap gap-1">
                      {pb.ebpfHooks.map((h) => (
                        <span
                          key={h}
                          className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 font-mono text-[10px] text-emerald-400"
                        >
                          {h}
                        </span>
                      ))}
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="lg:col-span-8 p-6 rounded-xl bg-slate-900/80 border border-slate-800 space-y-5">
              <div className="space-y-2 border-b border-slate-800 pb-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-emerald-400 uppercase tracking-wider">
                    {activePlaybook.layer}
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {activePlaybook.ebpfHooks.map((h) => (
                      <code
                        key={h}
                        className="px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-500/30 text-[11px] font-mono text-emerald-300"
                      >
                        {h}
                      </code>
                    ))}
                  </div>
                </div>
                <h3 className="text-xl font-bold text-white">{activePlaybook.title}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">
                  <strong className="text-slate-100">Failure Symptom:</strong> {activePlaybook.symptom}
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="p-3.5 rounded-lg bg-red-950/20 border border-red-500/20 space-y-1">
                  <div className="font-bold text-red-400 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" /> Why Conventional Tools Miss It
                  </div>
                  <p className="text-slate-300 leading-relaxed">{activePlaybook.traditionalBlindSpot}</p>
                </div>
                <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-500/30 space-y-1">
                  <div className="font-bold text-emerald-400 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5" /> How eBPF Pinpoints Root Cause
                  </div>
                  <p className="text-slate-300 leading-relaxed">{activePlaybook.ebpfAdvantage}</p>
                </div>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-emerald-400" /> Diagnostic CLI &amp; Kernel Telemetry Capture
                  </span>
                  <button
                    onClick={() => copyCode(activePlaybook.id, activePlaybook.diagnosticCommand)}
                    className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-white"
                  >
                    {copiedId === activePlaybook.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" /> Copy Command
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-emerald-300 overflow-x-auto">
                  {activePlaybook.diagnosticCommand}
                </pre>
              </div>

              <div className="space-y-2">
                <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                  Captured eBPF Ring-Buffer / Hubble Output
                </span>
                <p className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 leading-relaxed">
                  No captured output is available — run the diagnostic command above to capture live
                  ring-buffer / Hubble output for this scenario.
                </p>
              </div>

              <div className="p-3.5 rounded-lg bg-sky-950/30 border border-sky-500/30 text-xs text-sky-200">
                <strong className="text-sky-400">Recommended Remediation: </strong>
                {activePlaybook.remediation}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 7: LINUX 6.9+ BPF_TOKEN_CREATE DELEGATION & CROSS-DUTY RING-0 */}
      {activeTab === 'bpf-tokens-crossduty' && (
        <div className="space-y-6">
          {actionNotice && (
            <div
              className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
                actionNotice.type === 'ok'
                  ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
              }`}
            >
              <span>{actionNotice.text}</span>
              <button onClick={() => setActionNotice(null)} className="underline opacity-80">
                Dismiss
              </button>
            </div>
          )}

          {/* Linux 6.9+ BPF_TOKEN_CREATE Capability & Ring-0 Isolation Banner */}
          <div className="p-6 rounded-xl bg-slate-900/80 border border-sky-500/30 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-sky-500/20 text-sky-300 border border-sky-500/40">
                    Linux 6.9+ BPF_TOKEN_CREATE
                  </span>
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                    Kernel: {ebpfOverview?.bpfTokens.kernelRelease || 'Unknown'} (
                    {ebpfOverview?.bpfTokens.supportsBpfToken === true
                      ? 'Supported'
                      : ebpfOverview?.bpfTokens.supportsBpfToken === false
                        ? 'Requires >= 6.9'
                        : 'Unknown'})
                  </span>
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-purple-500/15 text-purple-300 border border-purple-500/30">
                    BPF-LSM Ring-0 Veto: {ebpfOverview?.bpfLsm.attached === true ? 'ENFORCED' : 'Not confirmed'}
                  </span>
                </div>
                <h2 className="text-lg font-bold text-white">
                  Unprivileged User Namespace (`CLONE_NEWUSER`) eBPF Delegation Without Host `CAP_BPF`
                </h2>
                <p className="text-xs text-slate-300 max-w-4xl leading-relaxed">
                  Axonwall mounts dedicated <code className="text-sky-300 font-mono">bpffs</code> instances configured
                  with the four Linux 6.9+ delegation bitmasks (<code className="text-slate-200 font-mono">delegate_cmds</code>,{' '}
                  <code className="text-slate-200 font-mono">delegate_progs</code>,{' '}
                  <code className="text-slate-200 font-mono">delegate_maps</code>,{' '}
                  <code className="text-slate-200 font-mono">delegate_attachs</code>) so rootless K3s{' '}
                  <code className="text-emerald-300 font-mono">hostUsers: false</code> pods and unprivileged LXC
                  containers can load XDP, TC, Socket, and Cgroup packet filters via{' '}
                  <code className="text-emerald-300 font-mono">LIBBPF_BPF_TOKEN_PATH=/sys/fs/bpf</code>. Simultaneously,
                  Axonwall&apos;s CO-RE BPF-LSM hooks (<code className="text-sky-300 font-mono">lsm/bpf_token_create</code> &amp;{' '}
                  <code className="text-sky-300 font-mono">lsm/bpf_token_cmd</code>) unconditionally veto{' '}
                  <code className="text-rose-300 font-mono">kprobe</code>,{' '}
                  <code className="text-rose-300 font-mono">tracepoint</code>,{' '}
                  <code className="text-rose-300 font-mono">perf_event</code>,{' '}
                  <code className="text-rose-300 font-mono">tracing</code>, and{' '}
                  <code className="text-rose-300 font-mono">lsm</code> so no tenant can invoke{' '}
                  <code className="text-rose-300 font-mono">bpf_probe_read_kernel()</code> across host RAM.
                </p>
              </div>
              <Link
                href="/system/mcp"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white shrink-0"
              >
                100% Accessible via MCP Server
                <ArrowUpRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 pt-1">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-bold uppercase text-sky-400">1. delegate_cmds</div>
                <div className="text-[11px] font-mono text-slate-200 mt-1 break-words">
                  prog_load : map_create : map_update_elem : link_create
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-bold uppercase text-emerald-400">2. delegate_progs (Safe Net)</div>
                <div className="text-[11px] font-mono text-slate-200 mt-1 break-words">
                  xdp : sched_cls : socket_filter : cgroup_skb : sock_ops
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-bold uppercase text-purple-400">3. delegate_maps &amp; attachs</div>
                <div className="text-[11px] font-mono text-slate-200 mt-1 break-words">
                  lru_hash : ringbuf : lpm_trie • xdp : tcx : cgroup_inet
                </div>
              </div>
              <div className="p-3 rounded-lg bg-rose-950/30 border border-rose-500/30">
                <div className="text-[10px] font-bold uppercase text-rose-400">4. Forbidden Ring-0 Mask</div>
                <div className="text-[11px] font-mono text-rose-200 mt-1 break-words">
                  {(
                    ebpfOverview?.bpfTokens.forbiddenRing0ProgTypes || [
                      'kprobe',
                      'tracepoint',
                      'perf_event',
                      'tracing',
                      'lsm',
                      'struct_ops',
                    ]
                  ).join(' • ')}
                </div>
              </div>
            </div>
          </div>

          {/* Dual-Stack + VLAN XDP Verdict Telemetry & Line-Rate Fast-Drop Workbench */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-7 p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-base font-bold text-white flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-emerald-400" />
                    Dual-Stack IPv4/IPv6 + 802.1Q/802.1ad VLAN XDP Fast-Drop Engine
                  </h3>
                  <p className="text-xs text-slate-400">
                    Drops attacker packets at the NIC DMA ring (<code className="text-rose-300 font-mono">XDP_DROP</code>)
                    before <code className="text-slate-300 font-mono">sk_buff</code> allocation with monotonic TTL expiry.
                  </p>
                </div>
                <span className="text-xs font-mono text-emerald-400">
                  {ebpfOverview?.dataplane.attachedInterfaces.length
                    ? `Attached: ${ebpfOverview.dataplane.attachedInterfaces.join(', ')}`
                    : 'LRU Maps Ready'}
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400">IPv4 / IPv6 Parsed</div>
                  <div className="text-sm font-bold font-mono text-white mt-0.5">
                    {(ebpfOverview?.dataplane.xdpStats.ipv4Packets ?? 0).toLocaleString()} /{' '}
                    {(ebpfOverview?.dataplane.xdpStats.ipv6Packets ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400">802.1Q / QinQ VLAN</div>
                  <div className="text-sm font-bold font-mono text-sky-400 mt-0.5">
                    {(ebpfOverview?.dataplane.xdpStats.vlanTaggedPackets ?? 0).toLocaleString()} pkts
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400">TCP SYN Observed</div>
                  <div className="text-sm font-bold font-mono text-amber-300 mt-0.5">
                    {(ebpfOverview?.dataplane.xdpStats.tcpSynPackets ?? 0).toLocaleString()} syns
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-slate-950 border border-rose-500/30">
                  <div className="text-[10px] text-rose-300">Line-Rate XDP_DROP</div>
                  <div className="text-sm font-bold font-mono text-rose-400 mt-0.5">
                    {(ebpfOverview?.dataplane.xdpStats.xdpDropPackets ?? 0).toLocaleString()} dropped
                  </div>
                </div>
              </div>

              <form onSubmit={handleXdpDrop} className="flex flex-col sm:flex-row gap-2.5">
                <input
                  type="text"
                  value={xdpDropIp}
                  onChange={(e) => setXdpDropIp(e.target.value)}
                  placeholder="Host IP or LPM CIDR to XDP_DROP (e.g. 198.51.100.0/24 or 2001:db8::/48)"
                  className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                />
                <input
                  type="number"
                  min={10}
                  max={604800}
                  value={xdpDropTtl}
                  onChange={(e) => setXdpDropTtl(Number(e.target.value))}
                  className="w-28 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                  title="TTL Seconds"
                />
                <button
                  type="submit"
                  disabled={actionBusy}
                  className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-xs font-semibold text-white whitespace-nowrap"
                >
                  Enforce XDP_DROP
                </button>
              </form>

              <form onSubmit={handleUpdateSynLimit} className="flex flex-col sm:flex-row items-center gap-2.5 p-2.5 rounded-lg bg-slate-950/70 border border-amber-500/20">
                <span className="text-[11px] text-amber-300 font-semibold whitespace-nowrap">
                  Ring-0 TCP SYN-Flood Shield (PPS):
                </span>
                <input
                  type="number"
                  min={0}
                  max={10000000}
                  value={synLimitPps}
                  onChange={(e) => setSynLimitPps(Number(e.target.value))}
                  placeholder="0 = off, ≥20 PPS active"
                  className="w-40 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs font-mono text-white"
                />
                <button
                  type="submit"
                  disabled={actionBusy}
                  className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-xs font-semibold text-white whitespace-nowrap"
                >
                  Apply SYN Limit
                </button>
                <span className="text-[10px] text-slate-400">
                  Per-1s atomic window in <code className="text-amber-300">syn_rate_map</code> (0 = off, ≥20 floor prevents SSH/HTTPS self-DoS)
                </span>
              </form>

              <div className="overflow-x-auto max-h-44">
                <table className="w-full text-left text-xs">
                  <thead className="text-[10px] uppercase text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-2">Blocked IP</th>
                      <th className="py-2 px-2">Family</th>
                      <th className="py-2 px-2">Dropped Pkts</th>
                      <th className="py-2 px-2">Expires In</th>
                      <th className="py-2 pl-2 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                    {!ebpfOverview?.dataplane.blockedIps.length ? (
                      <tr>
                        <td colSpan={5} className="py-4 text-center text-slate-500 font-sans">
                          No active XDP fast-drop entries in blocklist_map / blocklist6_map.
                        </td>
                      </tr>
                    ) : (
                      ebpfOverview.dataplane.blockedIps.map((entry) => (
                        <tr key={entry.ip}>
                          <td className="py-2 pr-2 text-rose-300">{entry.ip}</td>
                          <td className="py-2 px-2 uppercase text-slate-400">{entry.family}</td>
                          <td className="py-2 px-2 text-slate-200">{entry.droppedPackets.toLocaleString()}</td>
                          <td className="py-2 px-2 text-emerald-400">{entry.expiresInSeconds}s</td>
                          <td className="py-2 pl-2 text-right">
                            <button
                              onClick={() => handleXdpUnblock(entry.ip)}
                              className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[10px]"
                            >
                              Unblock
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Delegated bpffs Profile Manager & K3s Manifest Generator */}
            <div className="lg:col-span-5 p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-sky-400" />
                  Delegated `bpffs` Token Profiles &amp; K3s YAML
                </h3>
                <p className="text-xs text-slate-400">
                  Mount `/run/axonwall/bpffs-tokens/&lt;name&gt;` or render a rootless K3s `hostUsers: false` workload.
                </p>
              </div>

              <form onSubmit={handleCreateTokenProfile} className="space-y-2.5">
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    placeholder="Profile name"
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                  />
                  <select
                    value={tokenPreset}
                    onChange={(e) => setTokenPreset(e.target.value as any)}
                    className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  >
                    <option value="network-dataplane">network-dataplane (XDP + TC + L4)</option>
                    <option value="socket-observability">socket-observability (Read-Only)</option>
                    <option value="cgroup-microsegmentation">cgroup-microsegmentation</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={tokenTarget}
                    onChange={(e) => setTokenTarget(e.target.value)}
                    placeholder="Target (e.g. k3s-userns or lxc:net-sensor)"
                    className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200"
                  />
                  <button
                    type="submit"
                    disabled={actionBusy}
                    className="px-3.5 py-1.5 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-bold shrink-0"
                  >
                    Mount Token
                  </button>
                </div>
              </form>

              {ebpfOverview?.bpfTokens.activeProfiles?.length ? (
                <div className="space-y-1.5 max-h-32 overflow-y-auto">
                  {ebpfOverview.bpfTokens.activeProfiles.map((prof) => (
                    <div
                      key={prof.name}
                      className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs"
                    >
                      <div>
                        <div className="font-mono font-semibold text-sky-300">
                          {prof.name} <span className="text-[10px] text-emerald-400">({prof.preset})</span>
                        </div>
                        <div className="font-mono text-[10px] text-slate-500">{prof.mountPath}</div>
                      </div>
                      <button
                        onClick={() => handleDeleteTokenProfile(prof.name)}
                        className="p-1 rounded bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
                        title="Unmount token profile"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              ) : null}

              <div className="pt-2 border-t border-slate-800 space-y-2">
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={k3sPodName}
                    onChange={(e) => setK3sPodName(e.target.value)}
                    className="flex-1 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
                  />
                  <select
                    value={k3sKind}
                    onChange={(e) => setK3sKind(e.target.value as any)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  >
                    <option value="DaemonSet">DaemonSet</option>
                    <option value="Pod">Pod</option>
                  </select>
                  <button
                    type="button"
                    onClick={handleRenderK3sYaml}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white shrink-0"
                  >
                    Render YAML
                  </button>
                </div>

                {renderedK3sYaml && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>K3s UserNS + `LIBBPF_BPF_TOKEN_PATH` Manifest</span>
                      <button
                        type="button"
                        onClick={() => copyCode('k3s-token-yaml', renderedK3sYaml)}
                        className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                      >
                        {copiedId === 'k3s-token-yaml' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        {copiedId === 'k3s-token-yaml' ? 'Copied' : 'Copy YAML'}
                      </button>
                    </div>
                    <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[10px] text-emerald-300 max-h-44 overflow-auto">
                      {renderedK3sYaml}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* BPF-LSM Security Timeline & Least-Privilege Token Boundary Matrix */}
          <EbpfLsmAndTokenVisualizer overview={ebpfOverview} selectedPreset={tokenPreset} />

          {/* Cross-Duty Interactive Ring-0 Telemetry (Virt TAP/veth, K3s CNI, OpenZFS ARC/ZIL & Pools) */}
          <EbpfCrossDutyVisualizer overview={ebpfOverview} />
        </div>
      )}
    </div>
  );
}

export default function EbpfObservabilityConsolePage() {
  return (
    <PluginDisabledGate pluginId="coroot-ebpf-apm">
      <EbpfObservabilityConsolePageContent />
    </PluginDisabledGate>
  );
}

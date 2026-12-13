'use client';

import React, { useState } from 'react';
import {
  Activity,
  Cpu,
  FlaskConical,
  Globe,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import {
  type EbpfOverviewTelemetry,
  type RustL7PolicyConfig,
  type XdpPacketSimRequest,
  type XdpPacketSimResult,
} from '@/lib/ebpf-telemetry';
import {
  manageRustL7DomainBlockAction,
  runEbpfPacketSimAction,
  updateRustL7PolicyAction,
} from '@/server/agent';

interface EbpfRustL7AndPacketLabProps {
  overview: EbpfOverviewTelemetry | null;
  onRefresh: () => Promise<void>;
}

const SIM_PRESETS: Array<{
  id: string;
  label: string;
  desc: string;
  req: XdpPacketSimRequest;
}> = [
  {
    id: 'tls-clean',
    label: 'Clean TLS 1.3 SNI',
    desc: 'TCP :443 ClientHello with SNI axonwall.com',
    req: {
      family: 4,
      srcIp: '198.51.100.10',
      dstIp: '192.0.2.1',
      protocol: 'tcp',
      srcPort: 49152,
      dstPort: 443,
      vlanId: 0,
      tcpFlags: 'PSH|ACK',
      l7Preset: 'tls_sni',
      l7Target: 'axonwall.com',
      repeat: 10,
      applyActiveRules: true,
    },
  },
  {
    id: 'tls-blocked',
    label: 'Blocked C2 TLS SNI',
    desc: 'TLS ClientHello carrying blocklisted SNI',
    req: {
      family: 4,
      srcIp: '198.51.100.25',
      dstIp: '192.0.2.1',
      protocol: 'tcp',
      srcPort: 50220,
      dstPort: 443,
      vlanId: 100,
      tcpFlags: 'PSH|ACK',
      l7Preset: 'tls_sni',
      l7Target: 'c2.evil-beacon.example',
      repeat: 10,
      applyActiveRules: true,
    },
  },
  {
    id: 'dns-any',
    label: 'RFC 8482 DNS ANY Flood',
    desc: 'UDP :53 qtype=255 amplification probe',
    req: {
      family: 4,
      srcIp: '203.0.113.77',
      dstIp: '1.1.1.1',
      protocol: 'udp',
      srcPort: 54321,
      dstPort: 53,
      vlanId: 0,
      l7Preset: 'dns_any',
      l7Target: 'isc.org',
      repeat: 10,
      applyActiveRules: true,
    },
  },
  {
    id: 'dns-tunnel',
    label: 'High-Entropy DNS Tunnel',
    desc: 'Long base32/hex subdomain label exfil probe',
    req: {
      family: 4,
      srcIp: '198.51.100.44',
      dstIp: '8.8.8.8',
      protocol: 'udp',
      srcPort: 51920,
      dstPort: 53,
      vlanId: 0,
      l7Preset: 'dns_tunnel',
      l7Target: '0123456789abcdef0123456789abcdef0123456789abcdef.exfil.example',
      repeat: 10,
      applyActiveRules: true,
    },
  },
  {
    id: 'quic-v1',
    label: 'QUIC v1 Initial (HTTP/3)',
    desc: 'UDP :443 long-header Initial frame',
    req: {
      family: 6,
      srcIp: '2001:db8::10',
      dstIp: '2001:db8::1',
      protocol: 'udp',
      srcPort: 58000,
      dstPort: 443,
      vlanId: 0,
      l7Preset: 'quic_initial',
      repeat: 10,
      applyActiveRules: true,
    },
  },
];

export default function EbpfRustL7AndPacketLab({ overview, onRefresh }: EbpfRustL7AndPacketLabProps) {
  const fastPath = overview?.fastPath;
  const rustL7 = overview?.rustL7;
  const xdpStats = overview?.dataplane?.xdpStats;
  const daemonOnline = Boolean(overview && !overview.daemonDown);

  const [domainInput, setDomainInput] = useState('');
  const [domainTtl, setDomainTtl] = useState(3600);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);

  const [simReq, setSimReq] = useState<XdpPacketSimRequest>(SIM_PRESETS[0].req);
  const [simRunning, setSimRunning] = useState(false);
  const [simResult, setSimResult] = useState<XdpPacketSimResult | null>(null);

  const activePolicy: RustL7PolicyConfig = rustL7?.policy ?? {
    enabled: true,
    blockDnsAny: true,
    blockDnsTunnel: false,
    emitEvents: true,
    dnsMaxLabelLen: 44,
    dnsEntropyMin: 20,
    maxEventsPerSec: 64,
  };

  const handleTogglePolicy = async (patch: Partial<RustL7PolicyConfig>) => {
    setBusy(true);
    setNotice(null);
    try {
      const next: RustL7PolicyConfig = { ...activePolicy, ...patch };
      const res = await updateRustL7PolicyAction(next);
      if (!res.success) {
        setNotice({ ok: false, text: res.error || 'Failed to update Rust L7 policy.' });
      } else {
        setNotice({ ok: true, text: 'Updated Rust #![no_std] L7 XDP guard policy in kernel map.' });
        await onRefresh();
      }
    } catch (err: any) {
      setNotice({ ok: false, text: err?.message || 'Failed to update Rust L7 policy.' });
    } finally {
      setBusy(false);
    }
  };

  const handleBlockDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await manageRustL7DomainBlockAction({
        action: 'block',
        domain: domainInput.trim(),
        ttlSeconds: domainTtl,
        reason: 'Operator L7 SNI/DNS Block',
      });
      if (!res.success) {
        setNotice({ ok: false, text: res.error || 'Failed to add domain block.' });
      } else {
        setNotice({
          ok: true,
          text: `Programmed XDP_DROP for domain/SNI "${domainInput.trim().toLowerCase()}" in l7_domain_block_map.`,
        });
        setDomainInput('');
        await onRefresh();
      }
    } catch (err: any) {
      setNotice({ ok: false, text: err?.message || 'Failed to add domain block.' });
    } finally {
      setBusy(false);
    }
  };

  const handleUnblockDomain = async (domain: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await manageRustL7DomainBlockAction({ action: 'unblock', domain });
      if (!res.success) {
        setNotice({ ok: false, text: res.error || 'Failed to remove domain block.' });
      } else {
        setNotice({ ok: true, text: `Removed "${domain}" from l7_domain_block_map.` });
        await onRefresh();
      }
    } catch (err: any) {
      setNotice({ ok: false, text: err?.message || 'Failed to remove domain block.' });
    } finally {
      setBusy(false);
    }
  };

  const handleRunSimulation = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setSimRunning(true);
    setNotice(null);
    try {
      const res = await runEbpfPacketSimAction(simReq);
      if (!res.success || !res.result) {
        setNotice({ ok: false, text: res.error || 'BPF_PROG_TEST_RUN simulation failed.' });
      } else {
        setSimResult(res.result);
      }
    } catch (err: any) {
      setNotice({ ok: false, text: err?.message || 'BPF_PROG_TEST_RUN simulation failed.' });
    } finally {
      setSimRunning(false);
    }
  };

  const fastPathChecks = [
    { label: 'IPv4 Host Block Hash', active: Boolean(fastPath?.blockV4Active) },
    { label: 'IPv4 LPM CIDR Trie', active: Boolean(fastPath?.cidrV4Active) },
    { label: 'IPv6 Host Block Hash', active: Boolean(fastPath?.blockV6Active) },
    { label: 'IPv6 LPM CIDR Trie', active: Boolean(fastPath?.cidrV6Active) },
    { label: 'SYN Flood Meter', active: Boolean(fastPath?.synFloodActive) },
    { label: 'Rate-Limited RingBuf Drops', active: Boolean(fastPath?.ringbufActive) },
    { label: 'Rust L7 Tail-Call', active: Boolean(fastPath?.l7TailCallActive) },
  ];

  return (
    <div className="space-y-6">
      {notice && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
            notice.ok
              ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
              : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
          }`}
        >
          <span>{notice.text}</span>
          <button onClick={() => setNotice(null)} className="underline opacity-80">
            Dismiss
          </button>
        </div>
      )}

      {/* Architecture Overview & C Fast-Path Zero-Lookup Bypass Strip */}
      <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 text-[10px] font-bold uppercase">
                Stage 1: C XDP
              </span>
              <span className="text-slate-500 text-xs">-&gt; bpf_tail_call -&gt;</span>
              <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[10px] font-bold uppercase">
                Stage 2: Rust #![no_std] XDP
              </span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                  rustL7?.loaded
                    ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                    : 'bg-slate-800 border-slate-700 text-slate-400'
                }`}
              >
                {daemonOnline
                  ? rustL7?.loaded
                    ? rustL7.tailCallChained
                      ? 'Chained & Enforcing'
                      : 'Loaded (Tail-Call Off)'
                    : 'Standby / Unprivileged'
                  : 'Daemon Offline'}
              </span>
            </div>
            <h2 className="text-lg font-bold text-white mt-2 flex items-center gap-2">
              <Zap className="w-5 h-5 text-emerald-400" />
              C Fast-Path Runtime Feature Gating &amp; Rust L7 Tail-Call Pipeline
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Empty blocklists, empty LPM tries, and disabled SYN meters are skipped in O(1) via{' '}
              <code className="text-sky-300 font-mono">xdp_runtime_cfg_map</code> before handing clean TCP/UDP frames off
              to memory-safe panic-free Rust L7 inspection.
            </p>
          </div>
          <div className="grid grid-cols-2 gap-2.5 shrink-0">
            <div className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-right">
              <div className="text-[10px] text-slate-400 uppercase">Skipped Lookups</div>
              <div className="text-base font-bold font-mono text-emerald-400">
                {(xdpStats?.fastPathBypasses ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-800 text-right">
              <div className="text-[10px] text-slate-400 uppercase">Rust L7 Tail-Calls</div>
              <div className="text-base font-bold font-mono text-amber-300">
                {(xdpStats?.l7TailCalls ?? 0).toLocaleString()}
              </div>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
          {fastPathChecks.map((item) => (
            <div
              key={item.label}
              className={`p-2.5 rounded-lg border text-xs ${
                item.active
                  ? 'bg-sky-950/30 border-sky-500/40 text-sky-200'
                  : 'bg-slate-950/70 border-slate-800 text-slate-400'
              }`}
            >
              <div className="text-[10px] font-semibold truncate">{item.label}</div>
              <div
                className={`text-[10px] font-mono mt-1 font-bold ${
                  item.active ? 'text-sky-300' : 'text-emerald-400'
                }`}
              >
                {item.active ? 'ACTIVE LOOKUP' : '0-COST BYPASS'}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Rust L7 Guard Metrics + Policy + Domain/SNI Blocklist */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-amber-400" />
                Rust <code className="font-mono text-amber-300">xdp_l7_guard</code> Security &amp; Protocol Counters
              </h3>
              <p className="text-xs text-slate-400">
                Slice-bounded DNS QNAME, TLS ClientHello SNI, QUIC v1/v2 Initial, and HTTP/1.x parser (
                <code className="font-mono text-slate-300">l7_stats_map</code> PERCPU_ARRAY).
              </p>
            </div>
            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300">
              {rustL7?.language || 'rust-no-std'}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400">L7 Inspected</div>
              <div className="text-sm font-bold font-mono text-white mt-0.5">
                {(rustL7?.stats.inspectedPackets ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400">TLS ClientHellos / SNI Drop</div>
              <div className="text-sm font-bold font-mono text-sky-300 mt-0.5">
                {(rustL7?.stats.tlsClientHellos ?? 0).toLocaleString()} /{' '}
                <span className="text-rose-400">{(rustL7?.stats.tlsSniDrops ?? 0).toLocaleString()}</span>
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400">DNS Queries / ANY+Tunnel Drops</div>
              <div className="text-sm font-bold font-mono text-emerald-300 mt-0.5">
                {(rustL7?.stats.dnsQueries ?? 0).toLocaleString()} /{' '}
                <span className="text-rose-400">
                  {(
                    (rustL7?.stats.dnsAnyDrops ?? 0) +
                    (rustL7?.stats.dnsTunnelDrops ?? 0) +
                    (rustL7?.stats.dnsDomainDrops ?? 0)
                  ).toLocaleString()}
                </span>
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400">QUIC Initial / HTTP</div>
              <div className="text-sm font-bold font-mono text-purple-300 mt-0.5">
                {(rustL7?.stats.quicInitials ?? 0).toLocaleString()} /{' '}
                {(rustL7?.stats.httpRequests ?? 0).toLocaleString()}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
            <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-slate-800 cursor-pointer">
              <div>
                <div className="text-xs font-semibold text-white">Rust L7 Tail-Call</div>
                <div className="text-[10px] text-slate-400">Inspect TCP/UDP in XDP</div>
              </div>
              <input
                type="checkbox"
                checked={activePolicy.enabled}
                disabled={busy}
                onChange={(e) => void handleTogglePolicy({ enabled: e.target.checked })}
                className="accent-emerald-500 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-amber-500/30 cursor-pointer">
              <div>
                <div className="text-xs font-semibold text-amber-300">Drop DNS ANY (255)</div>
                <div className="text-[10px] text-slate-400">RFC 8482 amp shield</div>
              </div>
              <input
                type="checkbox"
                checked={activePolicy.blockDnsAny}
                disabled={busy}
                onChange={(e) => void handleTogglePolicy({ blockDnsAny: e.target.checked })}
                className="accent-amber-500 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950 border border-rose-500/30 cursor-pointer">
              <div>
                <div className="text-xs font-semibold text-rose-300">Block DNS Tunnel</div>
                <div className="text-[10px] text-slate-400">Label ≥{activePolicy.dnsMaxLabelLen}B / high entropy</div>
              </div>
              <input
                type="checkbox"
                checked={activePolicy.blockDnsTunnel}
                disabled={busy}
                onChange={(e) => void handleTogglePolicy({ blockDnsTunnel: e.target.checked })}
                className="accent-rose-500 w-4 h-4"
              />
            </label>
          </div>

          {/* Domain / SNI XDP_DROP Form & Active Table */}
          <form onSubmit={handleBlockDomain} className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="FQDN / TLS SNI to XDP_DROP (e.g. c2.evil-beacon.example)"
              className="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
            />
            <input
              type="number"
              min={10}
              max={604800}
              value={domainTtl}
              onChange={(e) => setDomainTtl(Number(e.target.value))}
              className="w-24 px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-white"
              title="TTL Seconds"
            />
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-xs font-semibold text-white whitespace-nowrap"
            >
              Block SNI / DNS
            </button>
          </form>

          <div className="overflow-x-auto max-h-44">
            <table className="w-full text-left text-xs">
              <thead className="text-[10px] uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-2">Blocked FQDN / SNI</th>
                  <th className="py-2 px-2">Drops</th>
                  <th className="py-2 px-2">Reason</th>
                  <th className="py-2 pl-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {!rustL7?.blockedDomains?.length ? (
                  <tr>
                    <td colSpan={4} className="py-4 text-center text-slate-500 font-sans">
                      No active FQDN/SNI entries in l7_domain_block_map.
                    </td>
                  </tr>
                ) : (
                  rustL7.blockedDomains.map((d) => (
                    <tr key={d.domain}>
                      <td className="py-2 pr-2 text-rose-300 flex items-center gap-1.5">
                        <Globe className="w-3 h-3 text-rose-400 shrink-0" />
                        {d.domain}
                      </td>
                      <td className="py-2 px-2 text-slate-200">{d.dropPackets.toLocaleString()}</td>
                      <td className="py-2 px-2 text-slate-400 font-sans text-[10px]">{d.reason}</td>
                      <td className="py-2 pl-2 text-right">
                        <button
                          type="button"
                          onClick={() => void handleUnblockDomain(d.domain)}
                          className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                          title="Unblock domain"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Rate-Limited RingBuf Feeds (C XDP Drops + Rust L7 Events) */}
        <div className="lg:col-span-5 p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
          <div>
            <h3 className="text-base font-bold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-sky-400" />
              Zero-Copy Rate-Limited RingBuf Streams
            </h3>
            <p className="text-xs text-slate-400">
              Capped in-kernel at ≤{activePolicy.maxEventsPerSec} events/s/CPU so floods cannot exhaust userspace CPU.
            </p>
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-bold uppercase text-amber-300 flex items-center justify-between">
              <span>Rust `l7_events_rb`</span>
              <span className="font-mono text-[10px] text-slate-400">
                {rustL7?.stats.ringbufEvents ?? 0} em / {rustL7?.stats.ringbufDrops ?? 0} throttled
              </span>
            </div>
            <div className="max-h-44 overflow-y-auto space-y-1.5 pr-1">
              {!rustL7?.recentEvents?.length ? (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-500">
                  No recent Rust L7 ringbuf events captured yet.
                </div>
              ) : (
                rustL7.recentEvents.slice(0, 12).map((ev, idx) => (
                  <div
                    key={`${ev.timestamp}-${idx}`}
                    className="p-2 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono flex items-center justify-between gap-2"
                  >
                    <div className="truncate">
                      <span
                        className={`font-bold mr-1.5 ${
                          ev.verdict === 'XDP_DROP' ? 'text-rose-400' : 'text-emerald-400'
                        }`}
                      >
                        {ev.eventType}
                      </span>
                      <span className="text-slate-300">{ev.domain || `${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort}`}</span>
                    </div>
                    <span className="text-[10px] text-slate-400 shrink-0">{ev.verdict}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="space-y-2 pt-2 border-t border-slate-800">
            <div className="text-[11px] font-bold uppercase text-rose-300 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5" />
              C `xdp_events_rb` Fast-Drop Feed
            </div>
            <div className="max-h-36 overflow-y-auto space-y-1.5 pr-1">
              {!fastPath?.recentDropEvents?.length ? (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-500">
                  Zero recent XDP_DROP ringbuf events.
                </div>
              ) : (
                fastPath.recentDropEvents.slice(0, 10).map((ev, idx) => (
                  <div
                    key={`${ev.timestamp}-${idx}`}
                    className="p-2 rounded-lg bg-slate-950 border border-rose-500/20 text-[11px] font-mono flex items-center justify-between gap-2"
                  >
                    <span className="text-rose-300 truncate">
                      {ev.srcIp} ({ev.protocol})
                    </span>
                    <span className="text-[10px] text-slate-400 truncate">{ev.reason}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Interactive Isolated Kernel BPF_PROG_TEST_RUN Packet Simulator */}
      <div className="p-5 rounded-xl bg-slate-900/80 border border-emerald-500/30 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-white flex items-center gap-2">
              <FlaskConical className="w-4 h-4 text-emerald-400" />
              Isolated Kernel <code className="font-mono text-emerald-300">BPF_PROG_TEST_RUN</code> Packet Lab
            </h3>
            <p className="text-xs text-slate-400">
              Synthesizes a real wire frame and benchmarks both C <code className="font-mono">xdp_flow_tracker</code>{' '}
              and Rust <code className="font-mono">xdp_l7_guard</code> inside an isolated ephemeral BPF sandbox (zero
              pollution of live NIC maps).
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {SIM_PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setSimReq(p.req)}
                className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 transition"
                title={p.desc}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleRunSimulation} className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2.5 text-xs">
          <label className="space-y-1">
            <span className="text-[10px] text-slate-400 uppercase">Family</span>
            <select
              value={simReq.family}
              onChange={(e) =>
                setSimReq((s) => ({
                  ...s,
                  family: Number(e.target.value) === 6 ? 6 : 4,
                  srcIp: Number(e.target.value) === 6 ? '2001:db8::10' : '198.51.100.10',
                  dstIp: Number(e.target.value) === 6 ? '2001:db8::1' : '192.0.2.1',
                }))
              }
              className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
            >
              <option value={4}>IPv4</option>
              <option value={6}>IPv6</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[10px] text-slate-400 uppercase">Src IP</span>
            <input
              type="text"
              value={simReq.srcIp}
              onChange={(e) => setSimReq((s) => ({ ...s, srcIp: e.target.value }))}
              className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] text-slate-400 uppercase">Proto / Dst Port</span>
            <div className="flex gap-1">
              <select
                value={simReq.protocol}
                onChange={(e) => setSimReq((s) => ({ ...s, protocol: e.target.value as any }))}
                className="w-20 px-1.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
              </select>
              <input
                type="number"
                min={0}
                max={65535}
                value={simReq.dstPort ?? 443}
                onChange={(e) => setSimReq((s) => ({ ...s, dstPort: Number(e.target.value) }))}
                className="w-20 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
              />
            </div>
          </label>
          <label className="space-y-1">
            <span className="text-[10px] text-slate-400 uppercase">L7 Dissector Preset</span>
            <select
              value={simReq.l7Preset || 'none'}
              onChange={(e) => setSimReq((s) => ({ ...s, l7Preset: e.target.value as any }))}
              className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
            >
              <option value="tls_sni">TLS ClientHello SNI</option>
              <option value="dns_query">DNS A Query</option>
              <option value="dns_any">DNS ANY (255)</option>
              <option value="dns_tunnel">DNS Tunnel Label</option>
              <option value="quic_initial">QUIC v1 Initial</option>
              <option value="http_get">HTTP/1.1 GET</option>
              <option value="none">Raw L4 Frame</option>
            </select>
          </label>
          <label className="space-y-1 lg:col-span-2">
            <span className="text-[10px] text-slate-400 uppercase">SNI / DNS FQDN Target</span>
            <input
              type="text"
              value={simReq.l7Target || ''}
              onChange={(e) => setSimReq((s) => ({ ...s, l7Target: e.target.value }))}
              placeholder="axonwall.com"
              className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] text-slate-400 uppercase">VLAN / Repeat</span>
            <div className="flex gap-1">
              <input
                type="number"
                min={0}
                max={4094}
                value={simReq.vlanId ?? 0}
                onChange={(e) => setSimReq((s) => ({ ...s, vlanId: Number(e.target.value) }))}
                className="w-16 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
                title="VLAN ID"
              />
              <input
                type="number"
                min={1}
                max={1000}
                value={simReq.repeat ?? 10}
                onChange={(e) => setSimReq((s) => ({ ...s, repeat: Number(e.target.value) }))}
                className="w-20 px-2 py-1.5 rounded bg-slate-950 border border-slate-700 font-mono text-white"
                title="Iterations"
              />
            </div>
          </label>
          <div className="flex items-end">
            <button
              type="submit"
              disabled={simRunning}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white h-[34px]"
            >
              <Play className="w-3.5 h-3.5" />
              {simRunning ? 'Running...' : 'Run in Kernel'}
            </button>
          </div>
        </form>

        {simResult && (
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`px-2.5 py-0.5 rounded font-mono font-bold ${
                    simResult.combinedVerdict === 'XDP_DROP'
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                      : simResult.combinedVerdict === 'XDP_PASS'
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                        : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  }`}
                >
                  Final Verdict: {simResult.combinedVerdict}
                </span>
                <span className="text-slate-400 font-mono">
                  {simResult.packetBytes}B frame • {simResult.repeat}x JIT avg total{' '}
                  <strong className="text-white">{simResult.totalDurationNs} ns</strong>
                </span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                {simResult.privileged ? 'CAP_BPF Kernel Executed' : 'Unprivileged Preview (Wire Built)'}
              </span>
            </div>

            {simResult.error && (
              <div className="text-xs text-amber-300 bg-amber-950/30 border border-amber-500/30 rounded-lg px-3 py-2">
                {simResult.error}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {simResult.stages.map((st) => (
                <div key={st.name} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-white flex items-center gap-1.5">
                      <Cpu className="w-3.5 h-3.5 text-sky-400" />
                      {st.name} ({st.language})
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold ${
                        st.verdict === 'XDP_DROP'
                          ? 'bg-rose-500/20 text-rose-300'
                          : st.verdict === 'XDP_PASS'
                            ? 'bg-emerald-500/20 text-emerald-300'
                            : 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {st.verdict}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-300">
                    Duration: {st.executed ? `${st.durationNs} ns/pkt` : 'skipped'} {st.note ? `• ${st.note}` : ''}
                  </div>
                </div>
              ))}
            </div>

            <div className="space-y-1">
              <div className="text-[10px] font-bold uppercase text-slate-400 flex items-center gap-1">
                <Terminal className="w-3 h-3" /> Synthesized Wire Frame Preview (First {Math.min(simResult.packetBytes, 96)}B)
              </div>
              <pre className="p-2.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-emerald-300 overflow-x-auto">
                {simResult.packetHexPreview}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

'use client';

import React, { memo } from 'react';
import { Handle, Position, type NodeProps } from '@xyflow/react';
import {
  AlertTriangle,
  Box,
  Boxes,
  Cloud,
  Cpu,
  Database,
  Globe,
  HardDrive,
  Layers,
  Lock,
  Network,
  Radio,
  Router,
  Server,
  Shield,
} from 'lucide-react';
import type { TopologyCanvasNode } from '@axonwall/lib/schemas';
import { HEALTH_TONE_CLASSES, type DcZoneFlowNode, type TopologyFlowNode } from '../types';

function NodeIcon({ kind }: { kind: TopologyCanvasNode['kind'] }) {
  const cls = 'w-4 h-4 shrink-0';
  switch (kind) {
    case 'wan':
      return <Globe className={`${cls} text-sky-400`} />;
    case 'edge-ngfw':
      return <Shield className={`${cls} text-emerald-400`} />;
    case 'switch':
    case 'patch-panel':
      return <Network className={`${cls} text-cyan-400`} />;
    case 'vault':
      return <Lock className={`${cls} text-amber-400`} />;
    case 'nas':
    case 'k3s-pvc':
      return <HardDrive className={`${cls} text-indigo-400`} />;
    case 'k3s-node':
      return <Cpu className={`${cls} text-sky-300`} />;
    case 'satellite':
      return <Radio className={`${cls} text-purple-400`} />;
    case 'vlan':
    case 'bridge-bond':
    case 'vip':
      return <Layers className={`${cls} text-teal-400`} />;
    case 'vpn-overlay':
    case 'haproxy':
      return <Router className={`${cls} text-violet-400`} />;
    case 'k3s-ingress':
    case 'k3s-crd':
      return <Cloud className={`${cls} text-cyan-300`} />;
    case 'k3s-service':
    case 'k3s-netpol':
      return <Database className={`${cls} text-emerald-300`} />;
    case 'k3s-workload':
    case 'kvm-vm':
    case 'lxc-container':
      return <Boxes className={`${cls} text-slate-300`} />;
    default:
      return <Server className={`${cls} text-slate-400`} />;
  }
}

function formatCompactBps(bps?: number): string {
  if (!bps || bps <= 0) return '';
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(1)}G`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)}M`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)}K`;
  return `${Math.round(bps)}b`;
}

export const TopologyNodeCard = memo(function TopologyNodeCard({ data, selected }: NodeProps<TopologyFlowNode>) {
  const model = data.model;
  const nodeTone = data.health?.status ?? 'yellow';
  const toneStyle = HEALTH_TONE_CLASSES[nodeTone];
  const ports =
    model.ports && model.ports.length > 0
      ? model.ports
      : [{ id: 'default', name: 'default', kind: 'generic' as const, vlanIds: [], planned: !model.managed }];

  const lodTier = data.lodTier ?? 'standard';
  const effectiveShowPorts = data.showPorts ?? lodTier !== 'compact';
  const effectiveShowMetadata = data.showMetadata ?? lodTier === 'detailed';
  const legibilityScale = data.legibilityScale ?? 1;
  const isDimmed = Boolean(data.isDimmed);
  const isFocusRoot = Boolean(data.isFocusRoot);

  const dcColor = typeof model.metadata?.dcColor === 'string' ? model.metadata.dcColor : undefined;
  const primaryIp = typeof model.metadata?.primaryIp === 'string' ? model.metadata.primaryIp : undefined;
  const jumpToDc = typeof model.metadata?.jumpToDc === 'string' ? model.metadata.jumpToDc : undefined;
  const isInterDcStub = model.metadata?.isInterDcStub === true;
  const isNamespaceGroup = model.metadata?.isNamespaceGroup === true;
  const namespaceKey = typeof model.metadata?.namespaceKey === 'string' ? model.metadata.namespaceKey : '';
  const memberKinds = typeof model.metadata?.memberKinds === 'string' ? model.metadata.memberKinds : '';
  const readySummary = typeof model.metadata?.readySummary === 'string' ? model.metadata.readySummary : '';
  const simState = data.simState;

  // Aggregate live node throughput across all ports
  let totalRx = 0;
  let totalTx = 0;
  for (const p of ports) {
    const ph = data.portHealth?.[`${model.id}:${p.id}`];
    totalRx += ph?.rxBps ?? 0;
    totalTx += ph?.txBps ?? 0;
  }
  const totalRateLabel = formatCompactBps(totalRx + totalTx);

  // Build concise micro-detail chips for Detailed mode / Always Show IPs & Specs
  const detailChips: string[] = [];
  if (effectiveShowMetadata && model.metadata) {
    const m = model.metadata;
    if (typeof m.k3sRoles === 'string' && m.k3sRoles) detailChips.push(`k3s: ${m.k3sRoles}`);
    if (typeof m.roles === 'string' && m.roles) detailChips.push(m.roles);
    if (typeof m.k3sStatus === 'string' && m.k3sStatus) detailChips.push(m.k3sStatus);
    if (typeof m.status === 'string' && m.status) detailChips.push(m.status);
    if (typeof m.haRole === 'string' && m.haRole) detailChips.push(`HA: ${m.haRole}`);
    if (typeof m.edgeRole === 'string' && m.edgeRole) detailChips.push(`edge: ${m.edgeRole}`);
    if (typeof m.clusterIp === 'string' && m.clusterIp) detailChips.push(m.clusterIp);
    if (typeof m.readyEndpoints === 'number') detailChips.push(`${m.readyEndpoints} ep`);
    if (typeof m.replicas === 'number') {
      const rdy = typeof m.readyReplicas === 'number' ? m.readyReplicas : '?';
      detailChips.push(`pods ${rdy}/${m.replicas}`);
    }
    if (typeof m.storageClass === 'string' && m.storageClass) detailChips.push(m.storageClass);
    if (typeof m.capacity === 'string' && m.capacity) detailChips.push(m.capacity);
    if (typeof m.cores === 'number') detailChips.push(`${m.cores}c`);
    if (typeof m.memoryMb === 'number') detailChips.push(`${Math.round(m.memoryMb / 1024 * 10) / 10}G`);
    if (typeof m.namespace === 'string' && m.namespace) detailChips.push(`ns:${m.namespace}`);
    if (Array.isArray(m.hosts) && m.hosts.length > 0) {
      detailChips.push(String(m.hosts[0]));
    }
  }

  return (
    <div
      className={`relative rounded-xl bg-slate-950/95 border transition-all duration-150 shadow-lg overflow-visible ${
        lodTier === 'compact' ? 'min-w-[175px] max-w-[230px]' : 'min-w-[235px] max-w-[295px]'
      } ${
        isDimmed ? 'opacity-20 saturate-50 hover:opacity-80' : 'opacity-100'
      } ${
        simState === 'severed'
          ? 'border-rose-500 ring-2 ring-rose-500/80 border-dashed opacity-75'
          : simState === 'impacted'
            ? 'border-rose-400 ring-2 ring-rose-500/60 animate-pulse'
            : simState === 'ha-protected'
              ? 'border-cyan-400 ring-2 ring-cyan-400/50'
              : data.isTraced || isFocusRoot
                ? 'ring-2 ring-sky-400 border-sky-400'
                : isInterDcStub
                  ? 'border-dashed border-amber-400/75 hover:border-amber-300'
                  : isNamespaceGroup
                    ? 'border-dashed border-cyan-400/70 hover:border-cyan-300'
                    : selected
                      ? 'ring-2 ring-white/45 ' + toneStyle.border
                      : toneStyle.border
      }`}
    >
      {model.datacenter && (
        <div
          className="px-3 py-0.5 text-[9px] font-mono uppercase tracking-wider flex items-center justify-between border-b border-slate-800/70 rounded-t-xl"
          style={{
            backgroundColor: `${dcColor || '#38bdf8'}18`,
            color: dcColor || '#38bdf8',
          }}
        >
          <span className="truncate font-semibold">
            {isInterDcStub ? `↗ ${model.datacenter}` : model.datacenter}
          </span>
          {simState === 'severed' ? (
            <span className="text-rose-300 ml-2 shrink-0 font-bold">✂ OUTAGE</span>
          ) : simState === 'impacted' ? (
            <span className="text-rose-300 ml-2 shrink-0 font-bold">ISOLATED</span>
          ) : simState === 'ha-protected' ? (
            <span className="text-cyan-300 ml-2 shrink-0 font-bold">HA BACKUP</span>
          ) : jumpToDc ? (
            <span className="text-amber-300 ml-2 shrink-0">Click to open</span>
          ) : isNamespaceGroup ? (
            <span className="text-cyan-300 ml-2 shrink-0">{readySummary}</span>
          ) : (
            primaryIp && <span className="text-slate-300/80 ml-2 shrink-0">{primaryIp}</span>
          )}
        </div>
      )}
      {/* Header */}
      <div
        className={`px-3 py-2 flex items-center justify-between gap-2 bg-slate-900/80 ${
          effectiveShowPorts || detailChips.length > 0 ? 'border-b border-slate-800/90' : 'rounded-b-xl'
        } ${!model.datacenter ? 'rounded-t-xl' : ''}`}
        title={data.health?.reason || model.label}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${toneStyle.dot}`} />
          <NodeIcon kind={model.kind} />
          <div className="min-w-0">
            <div
              className="text-xs font-semibold text-white truncate origin-left transition-transform"
              style={
                legibilityScale > 1
                  ? { transform: `scale(${Math.min(legibilityScale, 1.55)})`, lineHeight: '1.15' }
                  : undefined
              }
            >
              {model.label}
            </div>
            {lodTier !== 'compact' && (
              <div className="text-[10px] font-mono text-slate-400 uppercase tracking-wide flex items-center gap-1.5">
                <span>{model.kind}</span>
                <span>·</span>
                <span>{model.layer}</span>
              </div>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {!effectiveShowPorts && (
            <span
              className="px-1.5 py-0.5 rounded bg-slate-800/90 border border-slate-700/70 text-[9px] font-mono text-slate-300"
              title={`${ports.length} port(s)${totalRateLabel ? ` · ${totalRateLabel}bps active` : ''}`}
            >
              {totalRateLabel ? `⚡ ${totalRateLabel}` : `${ports.length}p`}
            </span>
          )}
          {(data.activeAlertsCount ?? 0) > 0 && (
            <span
              className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 text-[10px] font-mono text-rose-300 flex items-center gap-1 shrink-0"
              title="Active LibreNMS alerts"
            >
              <AlertTriangle className="w-3 h-3" />
              {data.activeAlertsCount}
            </span>
          )}
        </div>
      </div>

      {/* K3s Namespace Group Summary / Expand Button */}
      {isNamespaceGroup && (
        <div className="px-3 py-1.5 bg-cyan-950/30 border-b border-slate-800/80 flex items-center justify-between gap-2 text-[10px] font-mono">
          <span className="text-cyan-200 truncate">{memberKinds || readySummary}</span>
          {data.onToggleNamespaceExpand && namespaceKey && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                data.onToggleNamespaceExpand?.(namespaceKey);
              }}
              className="px-1.5 py-0.5 rounded bg-cyan-500/20 border border-cyan-400/40 text-cyan-200 hover:bg-cyan-500/35 shrink-0"
            >
              Expand
            </button>
          )}
        </div>
      )}

      {/* Micro-Details Strip (Detailed mode / Always Show IPs & Specs) */}
      {detailChips.length > 0 && (
        <div
          className={`px-2.5 py-1.5 bg-slate-900/50 flex flex-wrap items-center gap-1 ${
            effectiveShowPorts ? 'border-b border-slate-800/80' : 'rounded-b-xl'
          }`}
        >
          {detailChips.slice(0, 6).map((chip, i) => (
            <span
              key={`${chip}-${i}`}
              className="px-1.5 py-0.5 rounded bg-slate-800/80 border border-slate-700/60 text-[9px] font-mono text-slate-200 truncate max-w-[160px]"
            >
              {chip}
            </span>
          ))}
        </div>
      )}

      {/* Per-Port Endpoint Handles (preserved hidden in compact/collapsed mode so ReactFlow edges never detach) */}
      {effectiveShowPorts ? (
        <div className="py-1.5 divide-y divide-slate-800/50 rounded-b-xl">
          {ports.map((port) => {
            const pk = `${model.id}:${port.id}`;
            const pHealth = data.portHealth?.[pk];
            const pTone = pHealth?.status ?? 'yellow';
            const pStyle = HEALTH_TONE_CLASSES[pTone];
            const speedLabel =
              port.speedMbps && port.speedMbps >= 1000
                ? `${port.speedMbps / 1000}G`
                : port.speedMbps
                  ? `${port.speedMbps}M`
                  : port.mtu
                    ? `mtu:${port.mtu}`
                    : '';
            const rxLbl = formatCompactBps(pHealth?.rxBps);
            const txLbl = formatCompactBps(pHealth?.txBps);

            return (
              <div
                key={port.id}
                onClick={(e) => {
                  e.stopPropagation();
                  data.onSelectPort?.(model.id, port.id);
                }}
                className="relative px-3.5 py-1.5 flex flex-col gap-0.5 text-[11px] hover:bg-slate-900/70 cursor-pointer"
                title={pHealth?.reason || `${port.name} (${pTone})`}
              >
                <Handle
                  type="target"
                  position={Position.Left}
                  id={port.id}
                  className={`!w-2.5 !h-2.5 !border !border-slate-950 ${pStyle.dot}`}
                  style={{ left: -5 }}
                />
                <div className="flex items-center justify-between gap-2 w-full">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${pStyle.dot}`} />
                    <span className="font-mono text-slate-200 truncate">{port.name}</span>
                  </div>
                  <div className="flex items-center gap-1 text-[10px] font-mono text-slate-400 shrink-0">
                    {port.vlanIds?.length ? (
                      <span className="px-1 rounded bg-slate-800 text-slate-300">v{port.vlanIds.join(',')}</span>
                    ) : null}
                    {speedLabel ? <span>{speedLabel}</span> : null}
                    {port.planned ? <Box className="w-2.5 h-2.5 text-amber-400" /> : null}
                  </div>
                </div>
                {effectiveShowMetadata && (port.subnetCidr || rxLbl || txLbl) && (
                  <div className="pl-3.5 flex items-center justify-between gap-2 text-[9px] font-mono text-slate-400">
                    <span className="truncate">{port.subnetCidr || ''}</span>
                    {(rxLbl || txLbl) && (
                      <span className="text-emerald-300/90 shrink-0">
                        ↓{rxLbl || '0'} ↑{txLbl || '0'}
                      </span>
                    )}
                  </div>
                )}
                <Handle
                  type="source"
                  position={Position.Right}
                  id={port.id}
                  className={`!w-2.5 !h-2.5 !border !border-slate-950 ${pStyle.dot}`}
                  style={{ right: -5 }}
                />
              </div>
            );
          })}
        </div>
      ) : (
        /* Collapsed port handle anchors so edges remain cleanly attached to the card */
        <>
          <div
            className="absolute top-1/2 -left-1 -translate-y-1/2 w-2 h-2 rounded-full border border-slate-950 pointer-events-none"
            style={{ backgroundColor: toneStyle.stroke }}
          />
          <div
            className="absolute top-1/2 -right-1 -translate-y-1/2 w-2 h-2 rounded-full border border-slate-950 pointer-events-none"
            style={{ backgroundColor: toneStyle.stroke }}
          />
          {ports.map((port) => (
            <React.Fragment key={port.id}>
              <Handle
                type="target"
                position={Position.Left}
                id={port.id}
                className="!w-1.5 !h-1.5 !opacity-0 !border-0 pointer-events-none"
                style={{ left: -4, top: '50%' }}
              />
              <Handle
                type="source"
                position={Position.Right}
                id={port.id}
                className="!w-1.5 !h-1.5 !opacity-0 !border-0 pointer-events-none"
                style={{ right: -4, top: '50%' }}
              />
            </React.Fragment>
          ))}
        </>
      )}
    </div>
  );
});

export const DcZoneNode = memo(function DcZoneNode({ data }: NodeProps<DcZoneFlowNode>) {
  return (
    <div
      className="rounded-2xl border-2 border-dashed pointer-events-none select-none"
      style={{
        width: data.width,
        height: data.height,
        borderColor: `${data.color}66`,
        backgroundColor: `${data.color}0a`,
      }}
    >
      <div
        onDoubleClick={() => data.onZoomDc?.(data.datacenter)}
        className="px-4 py-2.5 flex items-center justify-between gap-3 border-b pointer-events-auto rounded-t-2xl cursor-pointer"
        style={{
          borderColor: `${data.color}44`,
          backgroundColor: `${data.color}18`,
        }}
        title="Double-click to zoom camera to this Data Center"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: data.color }} />
          <span className="text-sm font-semibold tracking-wide text-white truncate">{data.datacenter}</span>
          <span className="text-[10px] font-mono text-slate-300/90 px-1.5 py-0.5 rounded bg-slate-950/60 border border-slate-700/60">
            {data.nodeCount} nodes
          </span>
          {(data.infraCount ?? 0) > 0 && (
            <span className="text-[10px] font-mono text-emerald-300/90 hidden sm:inline">
              {data.infraCount} infra
            </span>
          )}
          {(data.k3sCount ?? 0) > 0 && (
            <span className="text-[10px] font-mono text-sky-300/90 hidden sm:inline">
              {data.k3sCount} k3s
            </span>
          )}
          {(data.vmCount ?? 0) > 0 && (
            <span className="text-[10px] font-mono text-purple-300/90 hidden sm:inline">
              {data.vmCount} vm
            </span>
          )}
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {data.onZoomDc && !data.isFocused && (
            <button
              type="button"
              onClick={() => data.onZoomDc?.(data.datacenter)}
              className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-950/70 border border-slate-700 text-slate-200 hover:bg-slate-800 hover:border-slate-500"
              title="Zoom camera to this Data Center (keeps all DCs on canvas)"
            >
              Zoom
            </button>
          )}
          {data.onFocusToggle && (
            <button
              type="button"
              onClick={() => data.onFocusToggle?.(data.datacenter)}
              className="px-2.5 py-0.5 rounded text-[10px] font-mono bg-slate-950/80 border border-slate-600 text-white hover:bg-slate-800"
            >
              {data.isFocused ? '← Show All DCs' : 'Isolate DC'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
});

export const TOPOLOGY_NODE_TYPES = {
  fabricNode: TopologyNodeCard,
  dcZone: DcZoneNode,
};

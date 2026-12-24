'use client';

import React, { memo } from 'react';
import { BaseEdge, EdgeLabelRenderer, getSmoothStepPath, type EdgeProps } from '@xyflow/react';
import {
  computeUtilizationPct,
  TRAFFIC_CLASS_STYLE,
  utilizationHeatmapColor,
} from '../topologyEnhancements';
import { HEALTH_TONE_CLASSES, type TopologyFlowEdge } from '../types';

function formatBps(bps?: number): string {
  if (!bps || bps <= 0) return '';
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(1)}G`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)}M`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)}K`;
  return `${Math.round(bps)}b`;
}

function trafficDurationSec(totalBps: number): number {
  if (totalBps >= 100_000_000) return 0.65;
  if (totalBps >= 10_000_000) return 1.0;
  if (totalBps >= 1_000_000) return 1.45;
  if (totalBps >= 50_000) return 2.1;
  return 3.1;
}

export const FabricEdge = memo(function FabricEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  selected,
}: EdgeProps<TopologyFlowEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 12,
  });

  const model = data?.model;
  const tone = data?.health?.status ?? 'yellow';
  const toneStyle = HEALTH_TONE_CLASSES[tone];
  const isPlanned = model?.status === 'planned';
  const isInterDc = Boolean(model?.interDc);
  const isFiber = model?.medium === 'fiber-om4' || model?.medium === 'fiber-os2' || model?.medium === 'sfp-dac';
  const isDimmed = Boolean(data?.isDimmed);
  const labelMode = data?.labelMode ?? 'auto';
  const lodTier = data?.lodTier ?? 'standard';
  const trafficAnimMode = data?.trafficAnimMode ?? 'live';
  const edgeColorMode = data?.edgeColorMode ?? 'health';
  const trafficClass = data?.trafficClass ?? 'general';
  const simState = data?.simState;
  const legibilityScale = data?.legibilityScale ?? 1;

  const rxBps = data?.health?.rxBps ?? 0;
  const txBps = data?.health?.txBps ?? 0;
  const speedMbps = data?.health?.speedMbps;
  const latencyMs = data?.health?.latencyMs;
  const lossPct = data?.health?.lossPct;
  const totalBps = rxBps + txBps;
  const hasRealTraffic = totalBps > 0;
  const isBidirectional = rxBps >= 10_000 && txBps >= 10_000;
  const utilPct = computeUtilizationPct(rxBps, txBps, speedMbps);
  const protoStyle = TRAFFIC_CLASS_STYLE[trafficClass];

  const shouldAnimate =
    simState !== 'severed' &&
    !isDimmed &&
    (trafficAnimMode === 'all'
      ? tone === 'green' || isInterDc || Boolean(data?.isTraced) || hasRealTraffic
      : trafficAnimMode === 'live'
        ? hasRealTraffic || Boolean(data?.isTraced)
        : false);

  const flowDur = shouldAnimate ? trafficDurationSec(totalBps) : 0;
  const packetCount = totalBps >= 100_000_000 ? 3 : totalBps >= 1_000_000 ? 2 : 1;
  const packetRadius = data?.isTraced || selected ? 3.8 : totalBps >= 50_000_000 ? 3.5 : isInterDc ? 3.2 : 2.7;

  const baseStroke =
    simState === 'severed'
      ? '#f43f5e'
      : simState === 'backup'
        ? '#22d3ee'
        : data?.isTraced
          ? '#38bdf8'
          : edgeColorMode === 'heatmap'
            ? utilizationHeatmapColor(utilPct)
            : edgeColorMode === 'protocol'
              ? protoStyle.color
              : isInterDc
                ? '#f59e0b'
                : toneStyle.stroke;

  const forwardPacketColor =
    simState === 'backup'
      ? '#67e8f9'
      : data?.isTraced
        ? '#7dd3fc'
        : edgeColorMode === 'protocol'
          ? protoStyle.glow
          : edgeColorMode === 'heatmap'
            ? utilizationHeatmapColor(utilPct)
            : isInterDc
              ? '#fde68a'
              : '#6ee7b7';
  const reversePacketColor = edgeColorMode === 'protocol' ? protoStyle.color : isInterDc ? '#fcd34d' : '#7dd3fc';

  const throughput = hasRealTraffic ? `${formatBps(rxBps)}/${formatBps(txBps)}` : '';
  const rttBadge =
    isInterDc && typeof latencyMs === 'number' && latencyMs > 0
      ? `${latencyMs.toFixed(latencyMs < 10 ? 1 : 0)}ms${typeof lossPct === 'number' && lossPct > 0 ? ` · ${lossPct}% loss` : ''}`
      : '';
  const pillText = [
    simState === 'severed' ? '✂ SEVERED' : simState === 'backup' ? 'HA BACKUP' : '',
    edgeColorMode === 'protocol' ? `[${protoStyle.label}]` : '',
    isInterDc ? `INTER-DC · ${model?.cableLabel || model?.medium || ''}` : (model?.cableLabel || model?.medium || ''),
    rttBadge,
    edgeColorMode === 'heatmap' && hasRealTraffic ? `${utilPct < 1 ? '<1' : utilPct.toFixed(0)}%` : throughput,
  ]
    .filter(Boolean)
    .join(' · ');

  const showLabel = (() => {
    if (!pillText && !selected) return false;
    if (selected || data?.isTraced || simState === 'severed' || simState === 'backup') return true;
    if (isDimmed) return false;
    switch (labelMode) {
      case 'all':
        return true;
      case 'none':
        return false;
      case 'selected':
        return false;
      case 'active':
        return hasRealTraffic || isInterDc;
      case 'auto':
      default:
        if (lodTier === 'compact') return isInterDc || hasRealTraffic;
        return true;
    }
  })();

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          stroke: baseStroke,
          strokeWidth: simState === 'severed' ? 3 : selected || data?.isTraced || simState === 'backup' ? 4 : isInterDc ? 3.2 : isFiber ? 2.8 : 2,
          strokeDasharray: simState === 'severed' ? '5 7' : isInterDc ? '8 5' : isPlanned ? '6 4' : model?.layer === 'vpn' ? '3 3' : undefined,
          opacity: isDimmed ? 0.14 : simState === 'severed' ? 0.85 : selected || data?.isTraced || simState === 'backup' ? 1 : isInterDc ? 0.95 : 0.85,
          transition: 'opacity 150ms ease, stroke-width 150ms ease, stroke 150ms ease',
        }}
      />
      {shouldAnimate && (
        <>
          <path
            d={edgePath}
            fill="none"
            stroke={forwardPacketColor}
            strokeWidth={selected || data?.isTraced ? 2.4 : 1.8}
            strokeDasharray="6 14"
            strokeLinecap="round"
            opacity={hasRealTraffic || data?.isTraced ? 0.6 : 0.35}
            pointerEvents="none"
            className="axonwall-edge-flow"
            style={{ animationDuration: `${flowDur}s` }}
          />
          {Array.from({ length: packetCount }).map((_, idx) => (
            <circle
              key={`fwd-${idx}`}
              r={packetRadius}
              fill={forwardPacketColor}
              opacity={0.95}
              pointerEvents="none"
              style={{ filter: `drop-shadow(0 0 4px ${forwardPacketColor})` }}
            >
              <animateMotion
                dur={`${flowDur}s`}
                begin={`${(-idx * flowDur) / packetCount}s`}
                repeatCount="indefinite"
                path={edgePath}
                keyPoints="0;1"
                keyTimes="0;1"
                calcMode="linear"
              />
            </circle>
          ))}
          {isBidirectional && (
            <circle
              r={Math.max(2.3, packetRadius - 0.4)}
              fill={reversePacketColor}
              opacity={0.9}
              pointerEvents="none"
              style={{ filter: `drop-shadow(0 0 4px ${reversePacketColor})` }}
            >
              <animateMotion
                dur={`${(flowDur * 1.15).toFixed(2)}s`}
                begin={`${(-flowDur * 0.4).toFixed(2)}s`}
                repeatCount="indefinite"
                path={edgePath}
                keyPoints="1;0"
                keyTimes="0;1"
                calcMode="linear"
              />
            </circle>
          )}
        </>
      )}
      {showLabel && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px) scale(${Math.min(legibilityScale, 1.35)})`,
              pointerEvents: 'all',
            }}
            title={data?.health?.reason || model?.cableLabel}
            className={`px-2 py-0.5 rounded-full text-[10px] font-mono border shadow-sm cursor-pointer transition-opacity ${
              simState === 'severed'
                ? 'bg-rose-950/95 border-rose-500 text-rose-200 font-semibold'
                : simState === 'backup'
                  ? 'bg-cyan-950/95 border-cyan-400 text-cyan-200 font-semibold'
                  : selected
                    ? 'bg-slate-900 border-sky-400 text-white'
                    : isInterDc
                      ? typeof lossPct === 'number' && lossPct > 0
                        ? 'bg-rose-950/90 border-rose-400/70 text-rose-200 font-semibold'
                        : 'bg-amber-950/90 border-amber-400/70 text-amber-200 font-semibold'
                      : `bg-slate-950/90 ${toneStyle.border} ${toneStyle.text}`
            }`}
          >
            {pillText || model?.id}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

export const TOPOLOGY_EDGE_TYPES = {
  fabricEdge: FabricEdge,
};

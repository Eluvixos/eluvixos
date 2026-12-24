'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  applyNodeChanges,
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  useStore,
  type Connection,
  type NodeChange,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Activity,
  AlertTriangle,
  Bookmark,
  Check,
  Crosshair,
  FileSpreadsheet,
  FolderTree,
  GitCommit,
  Globe,
  Layers,
  LayoutGrid,
  Loader2,
  Pause,
  Play,
  Plus,
  Radio,
  Redo2,
  RefreshCw,
  Route,
  Save,
  Scissors,
  Search,
  SlidersHorizontal,
  Trash2,
  Undo2,
  ZoomIn,
} from 'lucide-react';
import {
  analyzeTopologyDiagnostics,
  canonicalDcLabel,
  evaluateFabricHealth,
  type DcTopologySummary,
  type MultiDcNetBoxInventoryInput,
  type TopologyDiagnostic,
} from '@eluvixos/lib/compile/topology';
import {
  TopologyConfigSchema,
  type DesiredState,
  type TopologyCableEdge,
  type TopologyCanvasNode,
  type TopologyLayer,
} from '@eluvixos/lib/schemas';
import { getCurrentDesiredState, syncMultiDcNetBoxAction } from '@/server/agent';
import { useDesiredStateApply } from '@/lib/use-desired-state-apply';
import { autoLayoutTopologyNodes, computeDcZoneBounds } from './autoLayout';
import { CableCutSheetDrawer } from './drawers/CableCutSheetDrawer';
import { CommandPaletteModal } from './drawers/CommandPaletteModal';
import { DiagnosticsDrawer } from './drawers/DiagnosticsDrawer';
import { FabricSettingsModal } from './drawers/FabricSettingsModal';
import { InspectorDrawer } from './drawers/InspectorDrawer';
import { MultiDcNetBoxModal } from './drawers/MultiDcNetBoxModal';
import { PathTracerDrawer } from './drawers/PathTracerDrawer';
import { ScenarioManagerModal } from './drawers/ScenarioManagerModal';
import { StagedDiffModal } from './drawers/StagedDiffModal';
import { TriadSyncModal } from './drawers/TriadSyncModal';
import { TOPOLOGY_EDGE_TYPES } from './edges/FabricEdge';
import { buildProbeSnapshotForEval, hydrateFabricGraph } from './hydrateFabric';
import { TOPOLOGY_NODE_TYPES } from './nodes/TopologyNodes';
import {
  applyK3sNamespaceGrouping,
  BUILT_IN_BOOKMARKS,
  evaluateFailureSimulation,
  inferEdgeTrafficClass,
  loadCustomBookmarks,
  loadViewPrefs,
  saveCustomBookmarks,
  saveViewPrefs,
  TRAFFIC_CLASS_STYLE,
  type EdgeColorMode,
  type SavedViewBookmark,
} from './topologyEnhancements';
import {
  computeFocusNeighborhood,
  DEFAULT_TIER_VISIBILITY,
  NODE_KIND_CATALOG,
  type AnyTopologyFlowNode,
  type DcZoneFlowNode,
  type EdgeLabelMode,
  type EffectiveLodTier,
  type FocusDepthMode,
  type PortDisplayMode,
  type StagedK3sEdit,
  type StagedPeerEdit,
  type TopologyFilterLayer,
  type TopologyFlowEdge,
  type TopologyFlowNode,
  type TopologyLodMode,
  type TopologyTierVisibility,
  type TrafficAnimMode,
} from './types';
import { useFabricTelemetry } from './useFabricTelemetry';
import { useGraphHistory } from './useGraphHistory';

const LAYER_FILTERS: Array<{ id: TopologyFilterLayer; label: string }> = [
  { id: 'all', label: 'All Layers' },
  { id: 'physical', label: 'Physical' },
  { id: 'l2-l3', label: 'L2 / L3' },
  { id: 'vpn', label: 'VPN' },
  { id: 'k3s', label: 'K3s / Ingress' },
  { id: 'virt', label: 'KVM / LXC' },
];

type RightPanelMode = 'none' | 'inspector' | 'diagnostics' | 'cutsheet' | 'tracer';

function upsertById<T extends { id: string }>(items: T[], next: T): T[] {
  const idx = items.findIndex((i) => i.id === next.id);
  if (idx === -1) return [...items, next];
  const copy = items.slice();
  copy[idx] = next;
  return copy;
}

function TopologyStudioCanvas({ focusQuery }: { focusQuery?: string }) {
  const { fitView, setCenter } = useReactFlow();

  const [liveState, setLiveState] = useState<DesiredState | null>(null);
  const [draftState, setDraftState] = useState<DesiredState | null>(null);
  const [loadingState, setLoadingState] = useState(true);
  const [savingLayout, setSavingLayout] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const [activeScenarioId, setActiveScenarioId] = useState<string | undefined>(undefined);
  const [layerFilter, setLayerFilter] = useState<TopologyFilterLayer>('all');
  const [densityMode, setDensityMode] = useState<'full' | 'infra'>('full');
  const [dcFilter, setDcFilter] = useState<string>('all');
  const [lodMode, setLodMode] = useState<TopologyLodMode>('auto');
  const [portDisplayMode, setPortDisplayMode] = useState<PortDisplayMode>('auto');
  const [alwaysShowSpecs, setAlwaysShowSpecs] = useState(false);
  const [pinLegibility, setPinLegibility] = useState(true);
  const [edgeLabelMode, setEdgeLabelMode] = useState<EdgeLabelMode>('auto');
  const [edgeColorMode, setEdgeColorMode] = useState<EdgeColorMode>('health');
  const [trafficAnimMode, setTrafficAnimMode] = useState<TrafficAnimMode>('live');
  const [focusDepth, setFocusDepth] = useState<FocusDepthMode>('off');
  const [focusIsolate, setFocusIsolate] = useState(false);
  const [tierVisibility, setTierVisibility] = useState<TopologyTierVisibility>(DEFAULT_TIER_VISIBILITY);
  const [groupK3sByNamespace, setGroupK3sByNamespace] = useState(false);
  const [expandedNamespaces, setExpandedNamespaces] = useState<Set<string>>(() => new Set());
  const [prefsHydrated, setPrefsHydrated] = useState(false);
  const [customBookmarks, setCustomBookmarks] = useState<SavedViewBookmark[]>([]);
  const [newBookmarkName, setNewBookmarkName] = useState('');
  const [simMode, setSimMode] = useState(false);
  const [simDownNodes, setSimDownNodes] = useState<Set<string>>(() => new Set());
  const [simDownCables, setSimDownCables] = useState<Set<string>>(() => new Set());
  const [viewOptionsOpen, setViewOptionsOpen] = useState(false);
  const [showAddPalette, setShowAddPalette] = useState(true);

  // Hydrate persisted view preferences & custom bookmarks on client mount
  useEffect(() => {
    const p = loadViewPrefs();
    setLodMode(p.lodMode);
    setPortDisplayMode(p.portDisplayMode);
    setAlwaysShowSpecs(p.alwaysShowSpecs);
    setPinLegibility(p.pinLegibility);
    setEdgeLabelMode(p.edgeLabelMode);
    setEdgeColorMode(p.edgeColorMode);
    setTrafficAnimMode(p.trafficAnimMode);
    setFocusDepth(p.focusDepth);
    setFocusIsolate(p.focusIsolate);
    setDensityMode(p.densityMode);
    setTierVisibility(p.tierVisibility);
    setGroupK3sByNamespace(p.groupK3sByNamespace);
    setExpandedNamespaces(new Set(p.expandedNamespaces));
    setCustomBookmarks(loadCustomBookmarks());
    setPrefsHydrated(true);
  }, []);

  useEffect(() => {
    if (!prefsHydrated) return;
    saveViewPrefs({
      lodMode,
      portDisplayMode,
      alwaysShowSpecs,
      pinLegibility,
      edgeLabelMode,
      edgeColorMode,
      trafficAnimMode,
      focusDepth,
      focusIsolate,
      densityMode,
      tierVisibility,
      groupK3sByNamespace,
      expandedNamespaces: Array.from(expandedNamespaces),
    });
  }, [
    prefsHydrated,
    lodMode,
    portDisplayMode,
    alwaysShowSpecs,
    pinLegibility,
    edgeLabelMode,
    edgeColorMode,
    trafficAnimMode,
    focusDepth,
    focusIsolate,
    densityMode,
    tierVisibility,
    groupK3sByNamespace,
    expandedNamespaces,
  ]);

  const toggleSimNode = useCallback((nodeId: string) => {
    setSimDownNodes((prev) => {
      const next = new Set(prev);
      if (next.has(nodeId)) next.delete(nodeId);
      else next.add(nodeId);
      return next;
    });
  }, []);

  const toggleSimCable = useCallback((cableId: string) => {
    setSimDownCables((prev) => {
      const next = new Set(prev);
      if (next.has(cableId)) next.delete(cableId);
      else next.add(cableId);
      return next;
    });
  }, []);

  const toggleNamespaceExpand = useCallback((nsKey: string) => {
    setExpandedNamespaces((prev) => {
      const next = new Set(prev);
      if (next.has(nsKey)) next.delete(nsKey);
      else next.add(nsKey);
      return next;
    });
  }, []);

  const applyBookmark = useCallback((bm: SavedViewBookmark) => {
    if (bm.prefs.lodMode) setLodMode(bm.prefs.lodMode);
    if (bm.prefs.portDisplayMode) setPortDisplayMode(bm.prefs.portDisplayMode);
    if (bm.prefs.alwaysShowSpecs !== undefined) setAlwaysShowSpecs(bm.prefs.alwaysShowSpecs);
    if (bm.prefs.pinLegibility !== undefined) setPinLegibility(bm.prefs.pinLegibility);
    if (bm.prefs.edgeLabelMode) setEdgeLabelMode(bm.prefs.edgeLabelMode);
    if (bm.prefs.edgeColorMode) setEdgeColorMode(bm.prefs.edgeColorMode);
    if (bm.prefs.trafficAnimMode) setTrafficAnimMode(bm.prefs.trafficAnimMode);
    if (bm.prefs.focusDepth) setFocusDepth(bm.prefs.focusDepth);
    if (bm.prefs.focusIsolate !== undefined) setFocusIsolate(bm.prefs.focusIsolate);
    if (bm.prefs.densityMode) setDensityMode(bm.prefs.densityMode);
    if (bm.prefs.tierVisibility) setTierVisibility(bm.prefs.tierVisibility);
    if (bm.prefs.groupK3sByNamespace !== undefined) setGroupK3sByNamespace(bm.prefs.groupK3sByNamespace);
    if (bm.layerFilter) setLayerFilter(bm.layerFilter);
    if (bm.dcFilter) {
      pendingFitRef.current = bm.dcFilter === 'all' ? { mode: 'all' } : { mode: 'dc', dc: bm.dcFilter };
      setDcFilter(bm.dcFilter);
    }
    setBanner({ kind: 'ok', text: `Applied view bookmark "${bm.name}".` });
  }, []);

  const handleSaveBookmark = useCallback(() => {
    const name = newBookmarkName.trim();
    if (!name) return;
    const bm: SavedViewBookmark = {
      id: `custom-${Date.now().toString(36)}`,
      name,
      dcFilter,
      layerFilter,
      prefs: {
        lodMode,
        portDisplayMode,
        alwaysShowSpecs,
        pinLegibility,
        edgeLabelMode,
        edgeColorMode,
        trafficAnimMode,
        focusDepth,
        focusIsolate,
        densityMode,
        tierVisibility,
        groupK3sByNamespace,
      },
    };
    const next = [...customBookmarks, bm];
    setCustomBookmarks(next);
    saveCustomBookmarks(next);
    setNewBookmarkName('');
    setBanner({ kind: 'ok', text: `Saved bookmark "${name}".` });
  }, [newBookmarkName, dcFilter, layerFilter, lodMode, portDisplayMode, alwaysShowSpecs, pinLegibility, edgeLabelMode, edgeColorMode, trafficAnimMode, focusDepth, focusIsolate, densityMode, tierVisibility, groupK3sByNamespace, customBookmarks]);

  const handleDeleteBookmark = useCallback((id: string) => {
    const next = customBookmarks.filter((b) => b.id !== id);
    setCustomBookmarks(next);
    saveCustomBookmarks(next);
  }, [customBookmarks]);

  const zoomBucket = useStore((s) => {
    const z = s.transform[2];
    if (z < 0.58) return 'far';
    if (z < 0.95) return 'mid';
    return 'near';
  });
  const quantizedZoom = useStore((s) =>
    s.transform[2] < 0.78 ? Math.max(0.35, Math.round(s.transform[2] * 20) / 20) : 1,
  );
  const effectiveLodTier: EffectiveLodTier = useMemo(() => {
    if (lodMode !== 'auto') return lodMode;
    if (zoomBucket === 'far') return 'compact';
    if (zoomBucket === 'mid') return 'standard';
    return 'detailed';
  }, [lodMode, zoomBucket]);
  const effectiveShowPorts =
    portDisplayMode === 'expanded'
      ? true
      : portDisplayMode === 'collapsed'
        ? false
        : effectiveLodTier !== 'compact';
  const effectiveShowMetadata = alwaysShowSpecs || effectiveLodTier === 'detailed';
  const legibilityScale =
    pinLegibility && quantizedZoom < 0.78 ? Math.min(1.55, 0.78 / quantizedZoom) : 1;
  const [multiDcInventories, setMultiDcInventories] = useState<MultiDcNetBoxInventoryInput[]>([]);
  const [multiDcSummaries, setMultiDcSummaries] = useState<DcTopologySummary[]>([]);
  const [syncingMultiDc, setSyncingMultiDc] = useState(false);

  const [rightPanel, setRightPanel] = useState<RightPanelMode>('none');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedPortId, setSelectedPortId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [stagedModalOpen, setStagedModalOpen] = useState(false);
  const [triadModalOpen, setTriadModalOpen] = useState(false);
  const [multiDcModalOpen, setMultiDcModalOpen] = useState(false);
  const [paletteModalOpen, setPaletteModalOpen] = useState(false);
  const [scenarioModalOpen, setScenarioModalOpen] = useState(false);
  const [settingsModalOpen, setSettingsModalOpen] = useState(false);

  const [k3sEdits, setK3sEdits] = useState<StagedK3sEdit[]>([]);
  const [peerEdits, setPeerEdits] = useState<StagedPeerEdit[]>([]);

  const [traceEndpoints, setTraceEndpoints] = useState<{ src: string; dst: string }>({ src: '', dst: '' });
  const [tracedHighlight, setTracedHighlight] = useState<{ nodes: Set<string>; cables: Set<string> }>({
    nodes: new Set(),
    cables: new Set(),
  });

  const history = useGraphHistory();
  const initialFitDone = useRef(false);
  const multiDcFitDone = useRef(false);
  const pendingFitRef = useRef<{ mode: 'all' } | { mode: 'dc'; dc: string } | null>(null);
  const multiDcInFlightRef = useRef(false);

  const loadDesiredState = useCallback(async () => {
    setLoadingState(true);
    try {
      const s = await getCurrentDesiredState();
      setLiveState(s);
      setDraftState(structuredClone(s));
      setActiveScenarioId(s.topology?.activeScenarioId || undefined);
    } catch (err) {
      setBanner({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to load DesiredState',
      });
    } finally {
      setLoadingState(false);
    }
  }, []);

  const { applyState, refreshFingerprint } = useDesiredStateApply({
    onConfigChanged: () => {
      void loadDesiredState();
    },
  });

  useEffect(() => {
    void loadDesiredState();
  }, [loadDesiredState]);

  const pollingCfg = useMemo(
    () => draftState?.topology?.polling ?? { localIntervalSec: 5, peerIntervalSec: 10, pauseWhenHidden: true },
    [draftState?.topology?.polling],
  );

  const { fabric, nicHistory, probing, paused, setPaused, lastUpdated, probeError, probeNow } = useFabricTelemetry(pollingCfg);

  const refreshMultiDcNetBox = useCallback(async (silent = false) => {
    if (multiDcInFlightRef.current) return;
    multiDcInFlightRef.current = true;
    setSyncingMultiDc(true);
    try {
      const res = await syncMultiDcNetBoxAction({ action: 'pull-all' });
      const snapSources = res.snapshot?.sources ?? [];
      if (snapSources.length > 0) {
        const invs: MultiDcNetBoxInventoryInput[] = snapSources.map((s) => ({
          sourceId: s.sourceId,
          name: s.name,
          datacenter: canonicalDcLabel(s.datacenter),
          color: s.color,
          endpoint: s.inventory.endpoint,
          available: s.inventory.available,
          error: s.inventory.error,
          sites: s.inventory.sites ?? [],
          racks: s.inventory.racks ?? [],
          devices: s.inventory.devices ?? [],
          interfaces: s.inventory.interfaces ?? [],
          cables: s.inventory.cables ?? [],
          prefixes: s.inventory.prefixes ?? [],
          vlans: s.inventory.vlans ?? [],
        }));
        setMultiDcInventories(invs);
        setMultiDcSummaries(
          invs.map((inv) => ({
            sourceId: inv.sourceId,
            name: inv.name,
            datacenter: inv.datacenter,
            color: inv.color || '#38bdf8',
            available: inv.available,
            error: inv.error,
            endpoint: inv.endpoint,
            devices: inv.devices.length,
            cables: inv.cables.length,
            prefixes: inv.prefixes.length,
            vlans: inv.vlans.length,
            interDcLinks: 0,
            sites: inv.sites,
          })),
        );
        if (!silent) {
          const okCount = invs.filter((i) => i.available).length;
          setBanner({
            kind: okCount === invs.length ? 'ok' : 'err',
            text: `Synced ${okCount}/${invs.length} NetBox DC(s).`,
          });
        }
      } else if (!silent && res.error) {
        setBanner({ kind: 'err', text: res.error });
      }
    } catch (err) {
      if (!silent) {
        setBanner({
          kind: 'err',
          text: err instanceof Error ? err.message : 'Failed to sync multi-DC NetBox inventories',
        });
      }
    } finally {
      multiDcInFlightRef.current = false;
      setSyncingMultiDc(false);
    }
  }, []);

  useEffect(() => {
    if (!draftState) return;
    void refreshMultiDcNetBox(true);
    if (paused) return;
    const timer = setInterval(() => {
      if (typeof document === 'undefined' || document.visibilityState !== 'hidden') {
        void refreshMultiDcNetBox(true);
      }
    }, 30_000);
    return () => clearInterval(timer);
  }, [Boolean(draftState), paused, refreshMultiDcNetBox]);

  const activeScenario = useMemo(
    () =>
      activeScenarioId
        ? draftState?.topology?.scenarios?.find((sc) => sc.id === activeScenarioId)
        : undefined,
    [activeScenarioId, draftState?.topology?.scenarios],
  );

  const savedNodes = useMemo(
    () => activeScenario?.nodes ?? draftState?.topology?.nodes ?? [],
    [activeScenario?.nodes, draftState?.topology?.nodes],
  );
  const savedCables = useMemo(
    () => activeScenario?.cables ?? draftState?.topology?.cables ?? [],
    [activeScenario?.cables, draftState?.topology?.cables],
  );

  const hydrated = useMemo(
    () => hydrateFabricGraph(draftState, fabric, savedNodes, savedCables, multiDcInventories),
    [draftState, fabric, savedNodes, savedCables, multiDcInventories],
  );

  const probeEval = useMemo(() => buildProbeSnapshotForEval(fabric, draftState), [fabric, draftState]);

  const baseHealth = useMemo(
    () => evaluateFabricHealth(hydrated.nodes, hydrated.cables, probeEval),
    [hydrated.nodes, hydrated.cables, probeEval],
  );

  const grouped = useMemo(
    () => applyK3sNamespaceGrouping(hydrated.nodes, hydrated.cables, baseHealth, groupK3sByNamespace, expandedNamespaces),
    [hydrated.nodes, hydrated.cables, baseHealth, groupK3sByNamespace, expandedNamespaces],
  );

  const workingNodes = grouped.nodes;
  const workingCables = grouped.cables;
  const health = grouped.health;

  const simResult = useMemo(
    () => evaluateFailureSimulation(workingNodes, workingCables, simDownNodes, simDownCables),
    [workingNodes, workingCables, simDownNodes, simDownCables],
  );
  const hasSimActive = simDownNodes.size > 0 || simDownCables.size > 0;

  const diagnostics = useMemo(
    () => analyzeTopologyDiagnostics(hydrated.nodes, hydrated.cables, health, probeEval),
    [hydrated.nodes, hydrated.cables, health, probeEval],
  );

  const activeAlertCountByNode = useMemo(() => {
    const map = new Map<string, number>();
    const alerts = fabric?.librenms?.alerts ?? [];
    if (alerts.length === 0) return map;
    for (const n of hydrated.nodes) {
      const key = (n.hostRef || n.label).toLowerCase();
      const count = alerts.filter(
        (a) =>
          a.deviceHostname.toLowerCase().includes(key) ||
          key.includes(a.deviceHostname.toLowerCase()),
      ).length;
      if (count > 0) map.set(n.id, count);
    }
    return map;
  }, [fabric?.librenms?.alerts, hydrated.nodes]);

  const commitGraphToDraft = useCallback(
    (nextNodes: TopologyCanvasNode[], nextCables: TopologyCableEdge[], recordHistory = true) => {
      if (recordHistory) {
        history.pushSnapshot({ nodes: savedNodes, cables: savedCables });
      }
      setDraftState((prev) => {
        if (!prev) return prev;
        const cur = TopologyConfigSchema.parse(prev.topology ?? {});
        if (activeScenarioId) {
          return {
            ...prev,
            topology: {
              ...cur,
              scenarios: cur.scenarios.map((sc) =>
                sc.id === activeScenarioId
                  ? { ...sc, updatedAt: new Date().toISOString(), nodes: nextNodes, cables: nextCables }
                  : sc,
              ),
            },
          };
        }
        return {
          ...prev,
          topology: {
            ...cur,
            nodes: nextNodes,
            cables: nextCables,
          },
        };
      });
    },
    [activeScenarioId, history, savedCables, savedNodes],
  );

  // Distinct Data Centers present on canvas (for zone headers, counts & filter pills)
  const dcList = useMemo(() => {
    const map = new Map<
      string,
      { datacenter: string; color: string; count: number; infraCount: number; k3sCount: number; vmCount: number; available?: boolean; error?: string }
    >();
    const palette = ['#38bdf8', '#a78bfa', '#34d399', '#f59e0b', '#fb7185', '#2dd4bf'];
    for (const n of hydrated.nodes) {
      if (!n.datacenter) continue;
      const existing = map.get(n.datacenter);
      const isK3s = n.layer === 'k3s';
      const isVm = n.layer === 'virt';
      if (existing) {
        existing.count++;
        if (isK3s) existing.k3sCount++;
        else if (isVm) existing.vmCount++;
        else existing.infraCount++;
      } else {
        const col =
          typeof n.metadata?.dcColor === 'string'
            ? n.metadata.dcColor
            : palette[map.size % palette.length]!;
        const summary = multiDcSummaries.find(
          (s) => s.datacenter.toLowerCase() === n.datacenter!.toLowerCase(),
        );
        map.set(n.datacenter, {
          datacenter: n.datacenter,
          color: col,
          count: 1,
          infraCount: !isK3s && !isVm ? 1 : 0,
          k3sCount: isK3s ? 1 : 0,
          vmCount: isVm ? 1 : 0,
          available: summary?.available,
          error: summary?.error,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => {
      const aLocal = hydrated.nodes.some((n) => n.datacenter === a.datacenter && n.metadata?.isLocalDc === true);
      const bLocal = hydrated.nodes.some((n) => n.datacenter === b.datacenter && n.metadata?.isLocalDc === true);
      if (aLocal !== bLocal) return aLocal ? -1 : 1;
      return a.datacenter.localeCompare(b.datacenter);
    });
  }, [hydrated.nodes, multiDcSummaries]);

  const isInfraHiddenKind = (kind: TopologyCanvasNode['kind']) =>
    kind === 'k3s-ingress' ||
    kind === 'k3s-crd' ||
    kind === 'k3s-netpol' ||
    kind === 'k3s-service' ||
    kind === 'k3s-workload' ||
    kind === 'k3s-pvc';

  const passesTierVisibility = useCallback(
    (n: TopologyCanvasNode) => {
      if (n.kind === 'k3s-node') return tierVisibility.k3sNodes;
      if (n.kind === 'k3s-ingress' || n.kind === 'k3s-crd' || n.kind === 'k3s-netpol' || n.kind === 'k3s-service') {
        return tierVisibility.k3sNetworking;
      }
      if (n.kind === 'k3s-workload' || n.kind === 'k3s-pvc') return tierVisibility.k3sWorkloads;
      if (n.kind === 'kvm-vm' || n.kind === 'lxc-container') return tierVisibility.virt;
      return true;
    },
    [tierVisibility],
  );

  // Filtered nodes & cables for canvas display (with Inter-DC peer gateway stubs & optional neighborhood focus isolation)
  const { visibleNodeModels, visibleCableModels, focusSet } = useMemo(() => {
    const coreCandidates = workingNodes.filter((n) => {
      if (dcFilter !== 'all' && n.datacenter !== dcFilter) return false;
      if (densityMode === 'infra' && layerFilter === 'all' && isInfraHiddenKind(n.kind)) return false;
      if (!passesTierVisibility(n)) return false;
      if (layerFilter === 'all') return true;
      return n.layer === layerFilter || n.kind === 'wan' || n.kind === 'edge-ngfw';
    });

    const candidateIds = new Set(coreCandidates.map((n) => n.id));
    const candidateCables = workingCables.filter(
      (c) => candidateIds.has(c.sourceNodeId) && candidateIds.has(c.targetNodeId),
    );
    const hasFocusSelection =
      focusDepth !== 'off' && Boolean(selectedNodeId || selectedEdgeId);
    const computedFocus = hasFocusSelection
      ? computeFocusNeighborhood(
          selectedNodeId,
          selectedEdgeId,
          candidateCables,
          focusDepth === '2-hop' ? 2 : 1,
        )
      : { nodes: new Set<string>(), cables: new Set<string>() };

    const coreVisible =
      hasFocusSelection && focusIsolate && computedFocus.nodes.size > 0
        ? coreCandidates.filter((n) => computedFocus.nodes.has(n.id))
        : coreCandidates;
    const coreIdSet = new Set(coreVisible.map((n) => n.id));
    const stubNodes: TopologyCanvasNode[] = [];
    const stubEdges: TopologyCableEdge[] = [];

    if (dcFilter !== 'all') {
      let maxRightX = 600;
      let baseY = 120;
      for (const n of coreVisible) {
        maxRightX = Math.max(maxRightX, n.position.x + 340);
        if (n.kind === 'edge-ngfw') baseY = Math.min(baseY, n.position.y);
      }
      const seenStubByRemote = new Map<string, TopologyCanvasNode>();
      let stubIdx = 0;

      for (const c of workingCables) {
        if (!c.interDc) continue;
        const srcIn = coreIdSet.has(c.sourceNodeId);
        const dstIn = coreIdSet.has(c.targetNodeId);
        if (srcIn === dstIn) continue;
        const remoteId = srcIn ? c.targetNodeId : c.sourceNodeId;
        const remotePort = srcIn ? c.targetPortId : c.sourcePortId;
        const remoteNode = workingNodes.find((n) => n.id === remoteId);
        if (!remoteNode || !remoteNode.datacenter) continue;

        let stub = seenStubByRemote.get(remoteNode.id);
        if (!stub) {
          stub = {
            id: `stub-interdc-${remoteNode.id}`,
            kind: 'vpn-overlay',
            label: `${remoteNode.label} (${remoteNode.datacenter})`,
            hostRef: remoteNode.hostRef,
            datacenter: remoteNode.datacenter,
            netboxSourceId: remoteNode.netboxSourceId,
            layer: 'vpn',
            managed: false,
            position: { x: maxRightX + 120, y: Math.max(110, baseY) + stubIdx * 175 },
            ports: [{ id: remotePort, name: remotePort, kind: 'tunnel', vlanIds: [], planned: false }],
            metadata: {
              dcColor: remoteNode.metadata?.dcColor,
              isInterDcStub: true,
              jumpToDc: remoteNode.datacenter,
            },
          };
          seenStubByRemote.set(remoteNode.id, stub);
          stubNodes.push(stub);
          stubIdx++;
        } else if (!stub.ports.some((p) => p.id === remotePort)) {
          stub.ports = [
            ...stub.ports,
            { id: remotePort, name: remotePort, kind: 'tunnel', vlanIds: [], planned: false },
          ];
        }
        stubEdges.push({
          ...c,
          sourceNodeId: srcIn ? c.sourceNodeId : stub.id,
          targetNodeId: dstIn ? c.targetNodeId : stub.id,
        });
      }
    }

    const baseCables = workingCables.filter(
      (c) =>
        (layerFilter === 'all' || c.interDc || c.layer === layerFilter || c.layer === 'physical') &&
        coreIdSet.has(c.sourceNodeId) &&
        coreIdSet.has(c.targetNodeId),
    );

    return {
      visibleNodeModels: [...coreVisible, ...stubNodes],
      visibleCableModels: [...baseCables, ...stubEdges],
      focusSet: hasFocusSelection ? computedFocus : null,
    };
  }, [workingNodes, workingCables, layerFilter, densityMode, dcFilter, passesTierVisibility, focusDepth, focusIsolate, selectedNodeId, selectedEdgeId]);

  const handleZoomToDc = useCallback(
    (dc: string) => {
      if (dcFilter !== 'all') {
        pendingFitRef.current = { mode: 'dc', dc };
        setDcFilter('all');
        return;
      }
      const targetIds = visibleNodeModels
        .filter((n) => n.datacenter === dc && n.metadata?.isInterDcStub !== true)
        .map((n) => ({ id: n.id }));
      if (targetIds.length > 0) {
        void fitView({ nodes: targetIds, padding: 0.14, duration: 380, maxZoom: 1.25 });
      }
    },
    [dcFilter, fitView, visibleNodeModels],
  );

  const handleIsolateDc = useCallback((dc: string) => {
    setDcFilter((cur) => {
      const next = cur === dc ? 'all' : dc;
      pendingFitRef.current = next === 'all' ? { mode: 'all' } : { mode: 'dc', dc: next };
      return next;
    });
  }, []);

  const derivedRfNodes: AnyTopologyFlowNode[] = useMemo(() => {
    const zoneNodes: DcZoneFlowNode[] =
      dcList.length >= 1
        ? computeDcZoneBounds(visibleNodeModels).map((zb) => ({
            id: `dc-zone-${zb.datacenter}`,
            type: 'dcZone',
            position: { x: zb.x, y: zb.y },
            draggable: false,
            selectable: false,
            zIndex: -1,
            data: {
              datacenter: zb.datacenter,
              color: zb.color,
              nodeCount: zb.nodeCount,
              infraCount: zb.infraCount,
              k3sCount: zb.k3sCount,
              vmCount: zb.vmCount,
              width: zb.width,
              height: zb.height,
              isFocused: dcFilter === zb.datacenter,
              onFocusToggle: handleIsolateDc,
              onZoomDc: handleZoomToDc,
            },
          }))
        : [];
    const deviceNodes: TopologyFlowNode[] = visibleNodeModels.map((model) => {
        const portHealthMap: Record<string, (typeof health.portHealth)[string]> = {};
        for (const p of model.ports) {
          const pk = `${model.id}:${p.id}`;
          if (health.portHealth[pk]) {
            portHealthMap[pk] = health.portHealth[pk];
          }
        }
        return {
          id: model.id,
          type: 'fabricNode',
          position: model.position,
          selected: model.id === selectedNodeId,
          data: {
            model,
            health: health.nodeHealth[model.id],
            portHealth: portHealthMap,
            activeAlertsCount: activeAlertCountByNode.get(model.id) ?? 0,
            isTraced: tracedHighlight.nodes.has(model.id),
            lodTier: effectiveLodTier,
            showPorts: effectiveShowPorts,
            showMetadata: effectiveShowMetadata,
            legibilityScale,
            isDimmed: Boolean(focusSet && !focusIsolate && focusSet.nodes.size > 0 && !focusSet.nodes.has(model.id)),
            isFocusRoot: Boolean(focusSet && model.id === selectedNodeId),
            simState: simResult.severedNodes.has(model.id)
              ? 'severed'
              : simResult.impactedNodes.has(model.id)
                ? 'impacted'
                : simResult.haProtectedNodes.has(model.id)
                  ? 'ha-protected'
                  : undefined,
            onToggleNamespaceExpand: toggleNamespaceExpand,
            onToggleSimDown: toggleSimNode,
            onSelectPort: (nid, pid) => {
              setSelectedNodeId(nid);
              setSelectedPortId(pid);
              setSelectedEdgeId(null);
              setRightPanel('inspector');
            },
          },
        };
      });
    return [...zoneNodes, ...deviceNodes];
  }, [dcList, dcFilter, visibleNodeModels, health, selectedNodeId, activeAlertCountByNode, tracedHighlight.nodes, handleIsolateDc, handleZoomToDc, effectiveLodTier, effectiveShowPorts, effectiveShowMetadata, legibilityScale, focusSet, focusIsolate, simResult, toggleNamespaceExpand, toggleSimNode]);

  const [rfNodes, setRfNodes] = useState<AnyTopologyFlowNode[]>([]);

  useEffect(() => {
    setRfNodes(derivedRfNodes);
    if (!initialFitDone.current && derivedRfNodes.length > 0) {
      initialFitDone.current = true;
      const needle = focusQuery?.trim().toLowerCase();
      if (needle) {
        const target = hydrated.nodes.find((n) => {
          if (
            n.id.toLowerCase() === needle ||
            n.label.toLowerCase().includes(needle) ||
            (n.hostRef && n.hostRef.toLowerCase().includes(needle))
          ) {
            return true;
          }
          if (n.metadata && JSON.stringify(n.metadata).toLowerCase().includes(needle)) {
            return true;
          }
          return n.ports?.some((p) => p.subnetCidr && p.subnetCidr.split('/')[0]?.toLowerCase() === needle);
        });
        if (target) {
          setSelectedNodeId(target.id);
          setSelectedEdgeId(null);
          setRightPanel('inspector');
          setTimeout(() => {
            void fitView({ nodes: [{ id: target.id }], padding: 0.3, duration: 350, maxZoom: 1.4 });
          }, 80);
          return;
        }
      }
      setTimeout(() => {
        void fitView({ padding: 0.14, duration: 250 });
      }, 60);
    } else if (!multiDcFitDone.current && dcList.length >= 2 && dcFilter === 'all' && !selectedNodeId) {
      multiDcFitDone.current = true;
      setTimeout(() => {
        void fitView({ padding: 0.12, duration: 320 });
      }, 80);
    } else if (pendingFitRef.current) {
      const req = pendingFitRef.current;
      pendingFitRef.current = null;
      requestAnimationFrame(() => {
        setTimeout(() => {
          if (req.mode === 'all') {
            void fitView({ padding: 0.12, duration: 360 });
          } else {
            const ids = derivedRfNodes
              .filter(
                (rn) =>
                  rn.type === 'fabricNode' &&
                  rn.data.model.datacenter === req.dc &&
                  rn.data.model.metadata?.isInterDcStub !== true,
              )
              .map((rn) => ({ id: rn.id }));
            if (ids.length > 0) {
              void fitView({ nodes: ids, padding: 0.14, duration: 360, maxZoom: 1.2 });
            } else {
              void fitView({ padding: 0.16, duration: 360 });
            }
          }
        }, 40);
      });
    }
  }, [derivedRfNodes, dcList.length, dcFilter, selectedNodeId, fitView, focusQuery, hydrated.nodes]);

  const rfEdges: TopologyFlowEdge[] = useMemo(() => {
    const nodeById = new Map(workingNodes.map((n) => [n.id, n]));
    return visibleCableModels.map((model) => ({
      id: model.id,
      type: 'fabricEdge',
      source: model.sourceNodeId,
      sourceHandle: model.sourcePortId,
      target: model.targetNodeId,
      targetHandle: model.targetPortId,
      selected: model.id === selectedEdgeId,
      data: {
        model,
        health: health.cableHealth[model.id],
        isTraced: tracedHighlight.cables.has(model.id),
        labelMode: edgeLabelMode,
        lodTier: effectiveLodTier,
        trafficAnimMode,
        edgeColorMode,
        trafficClass: inferEdgeTrafficClass(model, fabric?.netflow, nodeById.get(model.sourceNodeId), nodeById.get(model.targetNodeId)),
        simState: simResult.severedCables.has(model.id)
          ? 'severed'
          : simResult.backupEdges.has(model.id)
            ? 'backup'
            : undefined,
        legibilityScale,
        isDimmed: Boolean(focusSet && !focusIsolate && focusSet.cables.size > 0 && !focusSet.cables.has(model.id)),
      },
    }));
  }, [visibleCableModels, workingNodes, health.cableHealth, selectedEdgeId, tracedHighlight.cables, edgeLabelMode, effectiveLodTier, trafficAnimMode, edgeColorMode, fabric?.netflow, simResult, legibilityScale, focusSet, focusIsolate]);

  const activeTrafficLinkCount = useMemo(
    () =>
      visibleCableModels.filter((c) => {
        const ch = health.cableHealth[c.id];
        return (ch?.rxBps ?? 0) + (ch?.txBps ?? 0) > 0;
      }).length,
    [visibleCableModels, health.cableHealth],
  );

  const handleNodesChange = useCallback((changes: NodeChange<AnyTopologyFlowNode>[]) => {
    setRfNodes((prev) => applyNodeChanges(changes, prev));
  }, []);

  const handleNodeDragStop = useCallback(
    (_evt: React.MouseEvent | MouseEvent | TouchEvent, draggedNode: AnyTopologyFlowNode) => {
      if (draggedNode.type === 'dcZone') return;
      const targetModel = hydrated.nodes.find((n) => n.id === draggedNode.id);
      if (!targetModel) return;
      const updatedNode: TopologyCanvasNode = {
        ...targetModel,
        position: {
          x: Math.round(draggedNode.position.x),
          y: Math.round(draggedNode.position.y),
        },
      };
      commitGraphToDraft(upsertById(savedNodes, updatedNode), savedCables, true);
    },
    [commitGraphToDraft, hydrated.nodes, savedCables, savedNodes],
  );

  const handleConnect = useCallback(
    (conn: Connection) => {
      if (!conn.source || !conn.target) return;
      const srcNode = hydrated.nodes.find((n) => n.id === conn.source);
      const dstNode = hydrated.nodes.find((n) => n.id === conn.target);
      const srcPort = conn.sourceHandle || srcNode?.ports[0]?.id || 'eth0';
      const dstPort = conn.targetHandle || dstNode?.ports[0]?.id || 'eth0';
      const isInterDc =
        Boolean(srcNode?.datacenter) &&
        Boolean(dstNode?.datacenter) &&
        srcNode?.datacenter !== dstNode?.datacenter;
      const layer: TopologyLayer = isInterDc
        ? 'vpn'
        : srcNode?.layer === 'k3s' || dstNode?.layer === 'k3s'
          ? 'k3s'
          : srcNode?.layer === 'vpn' || dstNode?.layer === 'vpn'
            ? 'vpn'
            : srcNode?.layer === 'l2-l3' || dstNode?.layer === 'l2-l3'
              ? 'l2-l3'
              : 'physical';
      const newEdge: TopologyCableEdge = {
        id: isInterDc ? `interdc-${Date.now().toString(36)}` : `cable-${Date.now().toString(36)}`,
        sourceNodeId: conn.source,
        sourcePortId: srcPort,
        targetNodeId: conn.target,
        targetPortId: dstPort,
        layer,
        medium: isInterDc ? 'wireguard' : layer === 'physical' ? 'rj45-cat6a' : layer === 'vpn' ? 'wireguard' : 'k3s-route',
        status: isInterDc ? 'installed' : layer === 'physical' ? 'planned' : 'virtual',
        cableLabel: isInterDc
          ? `${srcNode?.datacenter} ↔ ${dstNode?.datacenter} (${srcPort})`
          : layer === 'physical'
            ? `${srcPort} ↔ ${dstPort}`
            : undefined,
        vlanIds: [],
        ...(isInterDc
          ? {
              interDc: true,
              sourceDcId: srcNode?.netboxSourceId || srcNode?.datacenter,
              targetDcId: dstNode?.netboxSourceId || dstNode?.datacenter,
            }
          : {}),
      };
      const ensuredNodes = [srcNode, dstNode].reduce((acc, n) => (n ? upsertById(acc, n) : acc), savedNodes);
      commitGraphToDraft(ensuredNodes, upsertById(savedCables, newEdge), true);
      if (isInterDc && srcNode && dstNode) {
        setDraftState((prev) => {
          if (!prev) return prev;
          const cur = TopologyConfigSchema.parse(prev.topology ?? {});
          return {
            ...prev,
            topology: {
              ...cur,
              interDcLinks: [
                ...cur.interDcLinks,
                {
                  id: newEdge.id,
                  name: newEdge.cableLabel || `${srcNode.datacenter} ↔ ${dstNode.datacenter}`,
                  sourceDcId: srcNode.netboxSourceId || srcNode.datacenter || '',
                  sourceDevice: srcNode.hostRef || srcNode.label,
                  sourceInterface: srcPort,
                  targetDcId: dstNode.netboxSourceId || dstNode.datacenter || '',
                  targetDevice: dstNode.hostRef || dstNode.label,
                  targetInterface: dstPort,
                  medium: 'wireguard',
                  status: 'installed',
                  autoDetected: false,
                },
              ],
            },
          };
        });
      }
      setSelectedEdgeId(newEdge.id);
      setSelectedNodeId(null);
      setRightPanel('inspector');
    },
    [commitGraphToDraft, hydrated.nodes, savedCables, savedNodes],
  );

  const handleInsertCatalogNode = useCallback(
    (kind: TopologyCanvasNode['kind']) => {
      const cat = NODE_KIND_CATALOG.find((c) => c.kind === kind);
      if (!cat) return;
      const offset = (savedNodes.length % 6) * 35;
      const newNode: TopologyCanvasNode = {
        id: `custom-${kind}-${Date.now().toString(36)}`,
        kind,
        label: cat.label,
        layer: cat.layer,
        managed: false,
        position: { x: 420 + offset, y: 200 + offset },
        ports: structuredClone(cat.defaultPorts),
        metadata: {},
      };
      commitGraphToDraft(upsertById(savedNodes, newNode), savedCables, true);
      setSelectedNodeId(newNode.id);
      setSelectedEdgeId(null);
      setRightPanel('inspector');
    },
    [commitGraphToDraft, savedCables, savedNodes],
  );

  const handleUpdateNode = useCallback(
    (updated: TopologyCanvasNode) => {
      commitGraphToDraft(upsertById(savedNodes, updated), savedCables, true);
    },
    [commitGraphToDraft, savedCables, savedNodes],
  );

  const handleDeleteNode = useCallback(
    (nodeId: string) => {
      commitGraphToDraft(
        savedNodes.filter((n) => n.id !== nodeId),
        savedCables.filter((c) => c.sourceNodeId !== nodeId && c.targetNodeId !== nodeId),
        true,
      );
      if (selectedNodeId === nodeId) {
        setSelectedNodeId(null);
        setRightPanel('none');
      }
    },
    [commitGraphToDraft, savedCables, savedNodes, selectedNodeId],
  );

  const handleUpdateEdge = useCallback(
    (updated: TopologyCableEdge) => {
      commitGraphToDraft(savedNodes, upsertById(savedCables, updated), true);
    },
    [commitGraphToDraft, savedCables, savedNodes],
  );

  const handleDeleteEdge = useCallback(
    (edgeId: string) => {
      commitGraphToDraft(
        savedNodes,
        savedCables.filter((c) => c.id !== edgeId),
        true,
      );
      if (selectedEdgeId === edgeId) {
        setSelectedEdgeId(null);
        setRightPanel('none');
      }
    },
    [commitGraphToDraft, savedCables, savedNodes, selectedEdgeId],
  );

  const handleAutoLayout = useCallback(() => {
    const laidOutAll = autoLayoutTopologyNodes(hydrated.nodes);
    const savedIdSet = new Set(savedNodes.map((n) => n.id));
    const nextSaved = laidOutAll.map((n) =>
      savedIdSet.has(n.id) ? n : { ...n, position: n.position },
    );
    commitGraphToDraft(nextSaved, savedCables, true);
    setTimeout(() => {
      void fitView({ padding: 0.14, duration: 250 });
    }, 60);
  }, [commitGraphToDraft, fitView, hydrated.nodes, savedCables, savedNodes]);

  const handleUndo = useCallback(() => {
    const prev = history.undo({ nodes: savedNodes, cables: savedCables });
    if (prev) {
      commitGraphToDraft(prev.nodes, prev.cables, false);
    }
  }, [commitGraphToDraft, history, savedCables, savedNodes]);

  const handleRedo = useCallback(() => {
    const next = history.redo({ nodes: savedNodes, cables: savedCables });
    if (next) {
      commitGraphToDraft(next.nodes, next.cables, false);
    }
  }, [commitGraphToDraft, history, savedCables, savedNodes]);

  // Keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteModalOpen(true);
        return;
      }
      if (inInput) return;
      if (e.key === 'Escape' && dcFilter !== 'all' && !stagedModalOpen && !triadModalOpen && !multiDcModalOpen && !paletteModalOpen && !scenarioModalOpen && !settingsModalOpen) {
        e.preventDefault();
        pendingFitRef.current = { mode: 'all' };
        setDcFilter('all');
        return;
      }
      if (!e.ctrlKey && !e.metaKey && !e.altKey && !stagedModalOpen && !triadModalOpen && !multiDcModalOpen && !paletteModalOpen && !scenarioModalOpen && !settingsModalOpen) {
        if (e.key === '0') {
          pendingFitRef.current = { mode: 'all' };
          setDcFilter('all');
          return;
        }
        const lower = e.key.toLowerCase();
        if (lower === 'd') {
          const order: TopologyLodMode[] = ['auto', 'compact', 'standard', 'detailed'];
          setLodMode((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
          return;
        }
        if (lower === 't') {
          const order: TrafficAnimMode[] = ['live', 'all', 'off'];
          setTrafficAnimMode((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
          return;
        }
        if (lower === 'f') {
          const order: FocusDepthMode[] = ['off', '1-hop', '2-hop'];
          setFocusDepth((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
          return;
        }
        if (lower === 'h') {
          const order: EdgeColorMode[] = ['health', 'heatmap', 'protocol'];
          setEdgeColorMode((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
          return;
        }
        if (lower === 'g') {
          setGroupK3sByNamespace((cur) => !cur);
          return;
        }
        if (lower === 'x') {
          setSimMode((cur) => !cur);
          return;
        }
        const digitIdx = Number.parseInt(e.key, 10);
        if (digitIdx >= 1 && digitIdx <= dcList.length) {
          const targetDc = dcList[digitIdx - 1]!.datacenter;
          handleIsolateDc(targetDc);
          return;
        }
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
        e.preventDefault();
        if (e.shiftKey) handleRedo();
        else handleUndo();
      }
      if (e.key === 'Delete' || e.key === 'Backspace') {
        if (selectedEdgeId) {
          const existsSaved = savedCables.some((c) => c.id === selectedEdgeId);
          if (existsSaved) handleDeleteEdge(selectedEdgeId);
        } else if (selectedNodeId) {
          const node = hydrated.nodes.find((n) => n.id === selectedNodeId);
          if (node && !node.managed) handleDeleteNode(selectedNodeId);
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [handleDeleteEdge, handleDeleteNode, handleRedo, handleUndo, handleIsolateDc, hydrated.nodes, savedCables, selectedEdgeId, selectedNodeId, dcFilter, dcList, stagedModalOpen, triadModalOpen, multiDcModalOpen, paletteModalOpen, scenarioModalOpen, settingsModalOpen]);

  const handleQuickFix = useCallback(
    (diag: TopologyDiagnostic) => {
      if (!diag.quickFix || !diag.edgeId) return;
      const edgeModel = hydrated.cables.find((c) => c.id === diag.edgeId);
      if (!edgeModel) return;
      const patch = diag.quickFix.patch as Partial<TopologyCableEdge>;
      const patched: TopologyCableEdge = {
        ...edgeModel,
        ...patch,
      };
      commitGraphToDraft(savedNodes, upsertById(savedCables, patched), true);
      setBanner({ kind: 'ok', text: `Quick-Fix applied to cable ${patched.cableLabel || patched.id}` });
    },
    [commitGraphToDraft, hydrated.cables, savedCables, savedNodes],
  );

  const handleFocusTarget = useCallback(
    (nodeId?: string, edgeId?: string) => {
      if (nodeId) {
        const node = hydrated.nodes.find((n) => n.id === nodeId);
        setSelectedNodeId(nodeId);
        setSelectedEdgeId(null);
        setRightPanel('inspector');
        if (node) {
          void setCenter(node.position.x + 120, node.position.y + 80, { zoom: 1.05, duration: 300 });
        }
      } else if (edgeId) {
        setSelectedEdgeId(edgeId);
        setSelectedNodeId(null);
        setRightPanel('inspector');
      }
    },
    [hydrated.nodes, setCenter],
  );

  const handleSaveLayout = useCallback(async () => {
    if (!draftState) return;
    setSavingLayout(true);
    setBanner(null);
    try {
      const res = await applyState(draftState);
      if (res.success) {
        setLiveState(structuredClone(draftState));
        setBanner({ kind: 'ok', text: res.message || 'Saved topology layout to topology.yaml' });
      } else {
        setBanner({ kind: 'err', text: res.message || 'Failed to save topology layout' });
      }
    } catch (err) {
      setBanner({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to save topology layout',
      });
    } finally {
      setSavingLayout(false);
    }
  }, [applyState, draftState]);

  const stageLocalState = useCallback((updater: (prev: DesiredState) => DesiredState) => {
    setDraftState((prev) => (prev ? updater(prev) : prev));
  }, []);

  const stagedChangeCount = useMemo(() => {
    let count = k3sEdits.length + peerEdits.length;
    if (liveState && draftState && JSON.stringify(liveState) !== JSON.stringify(draftState)) {
      count += 1;
    }
    return count;
  }, [draftState, k3sEdits.length, liveState, peerEdits.length]);

  const diagErrorCount = useMemo(
    () => diagnostics.filter((d) => d.severity === 'error' || d.severity === 'warning').length,
    [diagnostics],
  );

  const selectedNode = useMemo(
    () => (selectedNodeId ? workingNodes.find((n) => n.id === selectedNodeId) ?? hydrated.nodes.find((n) => n.id === selectedNodeId) ?? null : null),
    [workingNodes, hydrated.nodes, selectedNodeId],
  );
  const selectedEdge = useMemo(
    () => (selectedEdgeId ? workingCables.find((c) => c.id === selectedEdgeId) ?? hydrated.cables.find((c) => c.id === selectedEdgeId) ?? null : null),
    [workingCables, hydrated.cables, selectedEdgeId],
  );

  if (loadingState) {
    return (
      <div className="h-full flex items-center justify-center bg-slate-950 text-slate-300 text-sm gap-2">
        <Loader2 className="w-4 h-4 animate-spin text-sky-400" />
        Loading Topology Studio...
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col bg-slate-950 text-slate-100 overflow-hidden">
      {/* Top Toolbar */}
      <header className="px-3 py-2 border-b border-slate-800 bg-slate-900 flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex flex-wrap items-center gap-1.5">
          {/* Layer Filters */}
          <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800">
            {LAYER_FILTERS.map((lf) => (
              <button
                key={lf.id}
                type="button"
                onClick={() => setLayerFilter(lf.id)}
                className={`px-2 py-1 rounded text-[11px] font-medium ${
                  layerFilter === lf.id
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {lf.label}
              </button>
            ))}
          </div>

          {/* Scenario Switcher */}
          <button
            type="button"
            onClick={() => setScenarioModalOpen(true)}
            className={`px-2.5 py-1.5 rounded-lg border text-xs font-medium flex items-center gap-1.5 ${
              activeScenario
                ? 'bg-amber-500/15 border-amber-500/50 text-amber-300'
                : 'bg-slate-950 border-slate-800 text-slate-200 hover:border-slate-700'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>{activeScenario ? `What-If: ${activeScenario.name}` : 'Live Fabric'}</span>
          </button>

          {/* Undo / Redo / Auto-Layout */}
          <div className="flex items-center gap-1">
            <button
              type="button"
              disabled={!history.canUndo}
              onClick={handleUndo}
              className="p-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white disabled:opacity-35"
              title="Undo (Ctrl+Z)"
            >
              <Undo2 className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              disabled={!history.canRedo}
              onClick={handleRedo}
              className="p-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white disabled:opacity-35"
              title="Redo (Ctrl+Shift+Z)"
            >
              <Redo2 className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleAutoLayout}
              className="px-2 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white text-xs flex items-center gap-1"
              title="Re-run tiered fabric auto-layout"
            >
              <LayoutGrid className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Layout</span>
            </button>
          </div>
        </div>

        {/* Right Toolbar Actions */}
        <div className="flex flex-wrap items-center gap-1.5">
          {/* Telemetry Live / Pause + Refresh */}
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className={`px-2 py-1.5 rounded border text-xs font-mono flex items-center gap-1 ${
              paused
                ? 'bg-slate-950 border-slate-700 text-slate-400'
                : 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
            }`}
            title={lastUpdated ? `Last probe: ${lastUpdated}` : 'Toggle live telemetry polling'}
          >
            {paused ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
            <span>{paused ? 'Paused' : 'Live'}</span>
          </button>

          <button
            type="button"
            onClick={() => void probeNow()}
            className="p-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white"
            title="Probe Fabric Now"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${probing ? 'animate-spin text-sky-400' : ''}`} />
          </button>

          <button
            type="button"
            onClick={() => setPaletteModalOpen(true)}
            className="px-2 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-white text-xs flex items-center gap-1"
            title="Command Palette (Ctrl+K)"
          >
            <Search className="w-3.5 h-3.5" />
            <span className="hidden lg:inline font-mono text-[11px]">Ctrl+K</span>
          </button>

          <button
            type="button"
            onClick={() => setRightPanel((p) => (p === 'tracer' ? 'none' : 'tracer'))}
            className={`px-2.5 py-1.5 rounded border text-xs flex items-center gap-1 ${
              rightPanel === 'tracer'
                ? 'bg-sky-600 border-sky-500 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            <Route className="w-3.5 h-3.5" />
            <span>Trace</span>
          </button>

          <button
            type="button"
            onClick={() => setRightPanel((p) => (p === 'diagnostics' ? 'none' : 'diagnostics'))}
            className={`px-2.5 py-1.5 rounded border text-xs flex items-center gap-1 ${
              rightPanel === 'diagnostics'
                ? 'bg-sky-600 border-sky-500 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            <AlertTriangle className={`w-3.5 h-3.5 ${diagErrorCount > 0 ? 'text-amber-400' : ''}`} />
            <span>Diag</span>
            {diagErrorCount > 0 && (
              <span className="px-1.5 rounded-full bg-amber-500/20 text-amber-300 font-mono text-[10px]">
                {diagErrorCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setRightPanel((p) => (p === 'cutsheet' ? 'none' : 'cutsheet'))}
            className={`px-2.5 py-1.5 rounded border text-xs flex items-center gap-1 ${
              rightPanel === 'cutsheet'
                ? 'bg-sky-600 border-sky-500 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span className="hidden md:inline">Cut-Sheet</span>
          </button>

          <button
            type="button"
            onClick={() => setMultiDcModalOpen(true)}
            className="px-2.5 py-1.5 rounded bg-sky-600/20 border border-sky-500/50 hover:bg-sky-600/30 text-sky-200 text-xs flex items-center gap-1"
            title="Stitch & manage multiple NetBox Data Centers"
          >
            <Globe className="w-3.5 h-3.5 text-sky-400" />
            <span>Multi-DC NetBox</span>
          </button>

          <button
            type="button"
            onClick={() => setTriadModalOpen(true)}
            className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 hover:border-slate-700 text-slate-200 text-xs"
          >
            Triad Sync
          </button>

          <button
            type="button"
            onClick={() => setSettingsModalOpen(true)}
            className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 hover:border-slate-700 text-slate-200 text-xs flex items-center gap-1"
            title="LLDP (WAN-Excluded) & Peer Hosts"
          >
            <Radio className="w-3.5 h-3.5 text-sky-400" />
            <span className="hidden xl:inline">LLDP &amp; Peers</span>
          </button>

          <button
            type="button"
            disabled={savingLayout || !draftState}
            onClick={() => void handleSaveLayout()}
            className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-medium flex items-center gap-1"
          >
            <Save className="w-3.5 h-3.5" />
            <span>{savingLayout ? 'Saving...' : 'Save'}</span>
          </button>

          <button
            type="button"
            onClick={() => setStagedModalOpen(true)}
            className={`px-3 py-1.5 rounded text-xs font-semibold flex items-center gap-1.5 ${
              stagedChangeCount > 0
                ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                : 'bg-slate-800 hover:bg-slate-700 text-slate-300'
            }`}
          >
            <GitCommit className="w-3.5 h-3.5" />
            <span>Diff / Apply</span>
            {stagedChangeCount > 0 && (
              <span className="px-1.5 py-0.2 rounded-full bg-black/30 font-mono text-[10px]">
                {stagedChangeCount}
              </span>
            )}
          </button>
        </div>
      </header>

      {/* Multi-DC Navigator & Zoom Bar */}
      {dcList.length > 0 && (
        <div className="px-3 py-1.5 border-b border-slate-800 bg-slate-950/90 flex flex-wrap items-center justify-between gap-2 text-[11px] shrink-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-slate-400 font-mono uppercase tracking-wider mr-0.5">DCs:</span>
            <button
              type="button"
              onClick={() => {
                pendingFitRef.current = { mode: 'all' };
                setDcFilter('all');
              }}
              className={`px-2.5 py-1 rounded-full border font-mono transition ${
                dcFilter === 'all'
                  ? 'bg-sky-600/25 border-sky-400 text-white'
                  : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-white hover:border-slate-500'
              }`}
              title="Shortcut: 0 or Esc"
            >
              All {dcList.length} DCs · {hydrated.cables.filter((c) => c.interDc).length} inter-DC
            </button>
            {dcList.map((dc, idx) => (
              <div
                key={dc.datacenter}
                className={`flex items-center rounded-full border font-mono overflow-hidden transition ${
                  dcFilter === dc.datacenter
                    ? 'bg-slate-800 border-white/70 text-white'
                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500'
                }`}
              >
                <button
                  type="button"
                  onClick={() => handleIsolateDc(dc.datacenter)}
                  className="px-2.5 py-1 flex items-center gap-1.5 hover:bg-white/5"
                  title={`Click to isolate ${dc.datacenter} (shortcut: ${idx + 1})${dc.error ? ` — ${dc.error}` : ''}`}
                >
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${dc.available === false ? 'ring-2 ring-rose-500/80' : ''}`}
                    style={{ backgroundColor: dc.color }}
                  />
                  <span className="font-semibold">{dc.datacenter}</span>
                  <span className="text-slate-400 text-[10px]">
                    {dc.infraCount}i{dc.k3sCount > 0 ? ` · ${dc.k3sCount}k` : ''}{dc.vmCount > 0 ? ` · ${dc.vmCount}v` : ''}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => handleZoomToDc(dc.datacenter)}
                  className="px-1.5 py-1 border-l border-slate-700/80 text-slate-400 hover:text-white hover:bg-slate-700/60"
                  title={`Zoom camera to ${dc.datacenter} (keeps all DCs visible)`}
                >
                  <ZoomIn className="w-3 h-3" />
                </button>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 relative">
            {/* Detail LOD Segmented Control (decoupled from camera zoom) */}
            <div
              className="flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5 font-mono text-[10px]"
              title="Card detail level — decoupled from zoom (shortcut: D)"
            >
              {(['auto', 'compact', 'standard', 'detailed'] as TopologyLodMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setLodMode(mode)}
                  className={`px-2 py-0.5 rounded capitalize transition ${
                    lodMode === mode
                      ? 'bg-sky-600 text-white'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {mode === 'auto' ? `Auto (${effectiveLodTier.slice(0, 3)})` : mode}
                </button>
              ))}
            </div>

            {/* Traffic Flow Animation Toggle */}
            <button
              type="button"
              onClick={() => {
                const order: TrafficAnimMode[] = ['live', 'all', 'off'];
                setTrafficAnimMode((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
              }}
              className={`px-2 py-1 rounded-lg border font-mono text-[10px] flex items-center gap-1 transition ${
                trafficAnimMode === 'off'
                  ? 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
                  : trafficAnimMode === 'all'
                    ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                    : 'bg-emerald-500/15 border-emerald-500/50 text-emerald-200'
              }`}
              title="Cycle traffic flow animation mode: Live / All Links / Off (shortcut: T)"
            >
              <Activity className={`w-3 h-3 ${trafficAnimMode !== 'off' ? 'animate-pulse' : ''}`} />
              <span>
                Traffic: {trafficAnimMode === 'live' ? `Live (${activeTrafficLinkCount})` : trafficAnimMode === 'all' ? 'All' : 'Off'}
              </span>
            </button>

            {/* Edge Color Mode (Health / Heatmap / Protocol) */}
            <button
              type="button"
              onClick={() => {
                const order: EdgeColorMode[] = ['health', 'heatmap', 'protocol'];
                setEdgeColorMode((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
              }}
              className={`px-2 py-1 rounded-lg border font-mono text-[10px] capitalize transition ${
                edgeColorMode === 'heatmap'
                  ? 'bg-orange-500/15 border-orange-400/60 text-orange-200'
                  : edgeColorMode === 'protocol'
                    ? 'bg-violet-500/15 border-violet-400/60 text-violet-200'
                    : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
              }`}
              title="Cycle edge color mode: Health / Heatmap / Protocol (shortcut: H)"
            >
              Color: {edgeColorMode}
            </button>

            {/* K3s Namespace Grouping Toggle */}
            <button
              type="button"
              onClick={() => setGroupK3sByNamespace((g) => !g)}
              className={`px-2 py-1 rounded-lg border font-mono text-[10px] flex items-center gap-1 transition ${
                groupK3sByNamespace
                  ? 'bg-cyan-500/15 border-cyan-400/60 text-cyan-200'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
              }`}
              title="Collapse K3s resources into expandable per-namespace super-nodes (shortcut: G)"
            >
              <FolderTree className="w-3 h-3" />
              <span>NS Group</span>
            </button>

            {/* Failure Simulation ("Pull the Cable") Toggle */}
            <button
              type="button"
              onClick={() => setSimMode((s) => !s)}
              className={`px-2 py-1 rounded-lg border font-mono text-[10px] flex items-center gap-1 transition ${
                simMode || hasSimActive
                  ? 'bg-rose-500/20 border-rose-400/70 text-rose-200'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
              }`}
              title="Failure Simulation: click or right-click any cable/node to sever it and preview blast radius (shortcut: X)"
            >
              <Scissors className="w-3 h-3" />
              <span>Sim{hasSimActive ? ` (${simDownNodes.size + simDownCables.size})` : ''}</span>
            </button>

            {/* Focus Spotlight Control */}
            <button
              type="button"
              onClick={() => {
                const order: FocusDepthMode[] = ['off', '1-hop', '2-hop'];
                setFocusDepth((cur) => order[(order.indexOf(cur) + 1) % order.length]!);
              }}
              className={`px-2 py-1 rounded-lg border font-mono text-[10px] flex items-center gap-1 transition ${
                focusDepth !== 'off'
                  ? 'bg-amber-500/15 border-amber-400/60 text-amber-200'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'
              }`}
              title="Highlight 1-hop or 2-hop neighborhood around selected node/edge (shortcut: F)"
            >
              <Crosshair className="w-3 h-3" />
              <span>Focus: {focusDepth === 'off' ? 'Off' : focusDepth}</span>
            </button>

            {/* Stack Density Presets */}
            <div className="flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5 font-mono text-[10px]">
              <button
                type="button"
                onClick={() => {
                  setDensityMode('full');
                  setTierVisibility(DEFAULT_TIER_VISIBILITY);
                  pendingFitRef.current = dcFilter === 'all' ? { mode: 'all' } : { mode: 'dc', dc: dcFilter };
                }}
                className={`px-2 py-0.5 rounded ${densityMode === 'full' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-white'}`}
              >
                Full
              </button>
              <button
                type="button"
                onClick={() => {
                  setDensityMode('full');
                  setTierVisibility({ k3sNodes: true, k3sNetworking: false, k3sWorkloads: false, virt: true });
                  pendingFitRef.current = dcFilter === 'all' ? { mode: 'all' } : { mode: 'dc', dc: dcFilter };
                }}
                className={`px-2 py-0.5 rounded ${
                  densityMode === 'full' && !tierVisibility.k3sNetworking && !tierVisibility.k3sWorkloads
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Infra+K3s
              </button>
              <button
                type="button"
                onClick={() => {
                  setDensityMode('infra');
                  setTierVisibility({ k3sNodes: false, k3sNetworking: false, k3sWorkloads: false, virt: false });
                  pendingFitRef.current = dcFilter === 'all' ? { mode: 'all' } : { mode: 'dc', dc: dcFilter };
                }}
                className={`px-2 py-0.5 rounded ${densityMode === 'infra' ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-white'}`}
              >
                Core
              </button>
            </div>

            {/* Granular View Options Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setViewOptionsOpen((v) => !v)}
                className={`px-2 py-1 rounded-lg border font-mono text-[10px] flex items-center gap-1 transition ${
                  viewOptionsOpen
                    ? 'bg-slate-800 border-sky-400 text-white'
                    : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white'
                }`}
                title="Fine-grained visibility, port row, edge label, and spotlight controls"
              >
                <SlidersHorizontal className="w-3 h-3" />
                <span>View</span>
              </button>
              {viewOptionsOpen && (
                <div className="absolute right-0 top-full mt-1.5 z-40 w-72 rounded-xl bg-slate-900/98 border border-slate-700 shadow-2xl p-3 space-y-3 text-[11px] font-sans">
                  <div className="flex items-center justify-between border-b border-slate-800 pb-1.5">
                    <span className="font-semibold text-white">View &amp; Detail Controls</span>
                    <button
                      type="button"
                      onClick={() => {
                        setLodMode('auto');
                        setPortDisplayMode('auto');
                        setAlwaysShowSpecs(false);
                        setPinLegibility(true);
                        setEdgeLabelMode('auto');
                        setTrafficAnimMode('live');
                        setFocusDepth('off');
                        setFocusIsolate(false);
                        setDensityMode('full');
                        setTierVisibility(DEFAULT_TIER_VISIBILITY);
                      }}
                      className="text-[10px] text-sky-400 hover:text-sky-300 underline"
                    >
                      Reset
                    </button>
                  </div>

                  <div className="space-y-1.5">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Node Tiers</div>
                    {(
                      [
                        ['k3sNodes', 'K3s Nodes'],
                        ['k3sNetworking', 'K3s Ingresses & Services'],
                        ['k3sWorkloads', 'K3s Workloads & PVCs'],
                        ['virt', 'KVM VMs & LXC Containers'],
                      ] as Array<[keyof TopologyTierVisibility, string]>
                    ).map(([key, label]) => (
                      <label key={key} className="flex items-center gap-2 text-slate-200 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={tierVisibility[key]}
                          onChange={(e) => {
                            setDensityMode('full');
                            setTierVisibility((prev) => ({ ...prev, [key]: e.target.checked }));
                          }}
                          className="rounded border-slate-600 bg-slate-950 text-sky-500"
                        />
                        <span>{label}</span>
                      </label>
                    ))}
                  </div>

                  <div className="space-y-1.5 border-t border-slate-800 pt-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Card Details</div>
                    <div className="flex items-center gap-1 rounded bg-slate-950 p-0.5 border border-slate-800 text-[10px] font-mono">
                      {(['auto', 'expanded', 'collapsed'] as PortDisplayMode[]).map((pm) => (
                        <button
                          key={pm}
                          type="button"
                          onClick={() => setPortDisplayMode(pm)}
                          className={`flex-1 py-0.5 rounded capitalize ${
                            portDisplayMode === pm ? 'bg-sky-600 text-white' : 'text-slate-400 hover:text-white'
                          }`}
                        >
                          {pm === 'expanded' ? 'Ports+' : pm === 'collapsed' ? 'Ports-' : 'Auto'}
                        </button>
                      ))}
                    </div>
                    <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={alwaysShowSpecs}
                        onChange={(e) => setAlwaysShowSpecs(e.target.checked)}
                        className="rounded border-slate-600 bg-slate-950 text-sky-500"
                      />
                      <span>Always show IPs, specs &amp; bps</span>
                    </label>
                    <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={pinLegibility}
                        onChange={(e) => setPinLegibility(e.target.checked)}
                        className="rounded border-slate-600 bg-slate-950 text-sky-500"
                      />
                      <span>Zoom-out legibility boost</span>
                    </label>
                  </div>

                  <div className="space-y-1.5 border-t border-slate-800 pt-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Edge Pills</div>
                    <select
                      value={edgeLabelMode}
                      onChange={(e) => setEdgeLabelMode(e.target.value as EdgeLabelMode)}
                      className="w-full px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-200 text-[11px]"
                    >
                      <option value="auto">Auto (by detail level)</option>
                      <option value="all">Always show all pills</option>
                      <option value="active">Active traffic &amp; Inter-DC only</option>
                      <option value="selected">Selected / traced only</option>
                      <option value="none">Hide all edge pills</option>
                    </select>
                  </div>

                  <div className="space-y-1.5 border-t border-slate-800 pt-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">Focus Spotlight</div>
                    <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={focusIsolate}
                        onChange={(e) => setFocusIsolate(e.target.checked)}
                        className="rounded border-slate-600 bg-slate-950 text-sky-500"
                      />
                      <span>Hide non-neighbor nodes (vs dim)</span>
                    </label>
                  </div>

                  <div className="space-y-1.5 border-t border-slate-800 pt-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1">
                      <Bookmark className="w-3 h-3 text-sky-400" />
                      Saved View Bookmarks
                    </div>
                    <div className="space-y-1 max-h-36 overflow-y-auto">
                      {[...BUILT_IN_BOOKMARKS, ...customBookmarks].map((bm) => (
                        <div key={bm.id} className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => applyBookmark(bm)}
                            className="flex-1 text-left px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 text-[10px] font-mono truncate"
                          >
                            {bm.name}
                          </button>
                          {!bm.builtIn && (
                            <button
                              type="button"
                              onClick={() => handleDeleteBookmark(bm.id)}
                              className="p-1 rounded hover:bg-rose-500/20 text-slate-500 hover:text-rose-300"
                              title="Delete bookmark"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                    <div className="flex items-center gap-1 pt-1">
                      <input
                        type="text"
                        value={newBookmarkName}
                        onChange={(e) => setNewBookmarkName(e.target.value)}
                        placeholder="Bookmark current view..."
                        className="flex-1 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-200 text-[10px] font-mono"
                      />
                      <button
                        type="button"
                        onClick={handleSaveBookmark}
                        className="px-2 py-1 rounded bg-sky-600 hover:bg-sky-500 text-white text-[10px] font-mono"
                      >
                        Save
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              disabled={syncingMultiDc}
              onClick={() => {
                void probeNow();
                void refreshMultiDcNetBox(false);
              }}
              className="px-2.5 py-1 rounded-lg bg-sky-600/20 border border-sky-500/40 hover:bg-sky-600/30 text-sky-200 font-mono flex items-center gap-1 disabled:opacity-50"
              title="Pull fresh inventory & telemetry from all 3 DCs"
            >
              <RefreshCw className={`w-3 h-3 ${syncingMultiDc ? 'animate-spin' : ''}`} />
              <span>Sync All DCs</span>
            </button>
          </div>
        </div>
      )}

      {/* Optional Status / Probe Banner */}
      {(banner || probeError) && (
        <div
          className={`px-4 py-1.5 text-xs flex items-center justify-between border-b shrink-0 ${
            banner?.kind === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
          }`}
        >
          <span className="flex items-center gap-1.5 font-mono">
            {banner?.kind === 'ok' ? <Check className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
            {banner?.text || probeError}
          </span>
          {banner && (
            <button type="button" onClick={() => setBanner(null)} className="text-[11px] underline">
              Dismiss
            </button>
          )}
        </div>
      )}

      {/* Workspace Body: Left Palette + ReactFlow Canvas + Right Drawer */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {showAddPalette ? (
          <aside className="w-52 shrink-0 bg-slate-950 border-r border-slate-800 flex flex-col overflow-hidden">
            <div className="px-3 py-2.5 border-b border-slate-800 flex items-center justify-between bg-slate-900">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                Add Fabric Node
              </span>
              <button
                type="button"
                onClick={() => setShowAddPalette(false)}
                className="text-[11px] text-slate-400 hover:text-white"
              >
                Hide
              </button>
            </div>
            <div className="p-2 space-y-1 overflow-y-auto flex-1 text-xs">
              {NODE_KIND_CATALOG.map((item) => (
                <button
                  key={item.kind}
                  type="button"
                  onClick={() => handleInsertCatalogNode(item.kind)}
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-left flex items-center justify-between gap-1.5"
                >
                  <span className="truncate text-slate-200 flex items-center gap-1.5">
                    <Plus className="w-3 h-3 text-sky-400 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="font-mono text-[10px] text-slate-500 shrink-0">{item.layer}</span>
                </button>
              ))}
            </div>
          </aside>
        ) : (
          <div className="border-r border-slate-800 bg-slate-950 p-1.5 flex items-start">
            <button
              type="button"
              onClick={() => setShowAddPalette(true)}
              className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300"
              title="Show Add Node Palette"
            >
              <Plus className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* ReactFlow Canvas */}
        <div className="flex-1 min-w-0 h-full relative bg-slate-950">
          <ReactFlow
            nodes={rfNodes}
            edges={rfEdges}
            nodeTypes={TOPOLOGY_NODE_TYPES}
            edgeTypes={TOPOLOGY_EDGE_TYPES}
            onNodesChange={handleNodesChange}
            onNodeDragStop={handleNodeDragStop}
            onConnect={handleConnect}
            onNodeClick={(_e, node) => {
              if (node.type === 'dcZone') return;
              if (simMode) {
                toggleSimNode(node.id);
                return;
              }
              const jumpDc = node.data?.model?.metadata?.jumpToDc;
              if (typeof jumpDc === 'string' && jumpDc) {
                pendingFitRef.current = { mode: 'dc', dc: jumpDc };
                setDcFilter(jumpDc);
                return;
              }
              setSelectedNodeId(node.id);
              setSelectedPortId(null);
              setSelectedEdgeId(null);
              setRightPanel('inspector');
            }}
            onNodeContextMenu={(e, node) => {
              if (node.type === 'dcZone') return;
              e.preventDefault();
              toggleSimNode(node.id);
            }}
            onEdgeClick={(_e, edge) => {
              if (simMode) {
                toggleSimCable(edge.id);
                return;
              }
              setSelectedEdgeId(edge.id);
              setSelectedNodeId(null);
              setSelectedPortId(null);
              setRightPanel('inspector');
            }}
            onEdgeContextMenu={(e, edge) => {
              e.preventDefault();
              toggleSimCable(edge.id);
            }}
            onPaneClick={() => {
              setSelectedNodeId(null);
              setSelectedPortId(null);
              setSelectedEdgeId(null);
            }}
            minZoom={0.2}
            maxZoom={2.2}
            colorMode="dark"
          >
            <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="#1e293b" />
            <Controls className="!bg-slate-900 !border-slate-800 !text-slate-200" />
            <MiniMap
              className="!bg-slate-900 !border !border-slate-800"
              nodeColor={(n) => {
                const status = (n.data as TopologyFlowNode['data'])?.health?.status;
                return status === 'red' ? '#ef4444' : status === 'green' ? '#10b981' : '#f59e0b';
              }}
            />
          </ReactFlow>

          {/* Isolated-DC Breadcrumb Overlay */}
          {dcFilter !== 'all' && (
            <div className="absolute top-3 left-3 z-10 px-3 py-1.5 rounded-lg bg-slate-900/95 border border-slate-700 shadow-lg text-xs flex items-center gap-2 font-mono">
              <button
                type="button"
                onClick={() => {
                  pendingFitRef.current = { mode: 'all' };
                  setDcFilter('all');
                }}
                className="text-sky-400 hover:text-sky-300 underline"
              >
                All {dcList.length} DCs
              </button>
              <span className="text-slate-500">/</span>
              <span className="text-white font-semibold">{dcFilter}</span>
              <button
                type="button"
                onClick={() => {
                  pendingFitRef.current = { mode: 'all' };
                  setDcFilter('all');
                }}
                className="ml-1 px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-[10px] text-slate-300"
              >
                Esc
              </button>
            </div>
          )}

          {/* Failure Simulation Blast-Radius Banner */}
          {(simMode || hasSimActive) && (
            <div className="absolute top-3 right-3 z-20 max-w-md px-3 py-2 rounded-lg bg-rose-950/95 border border-rose-500/70 shadow-xl text-[11px] font-mono text-rose-100 space-y-1">
              <div className="flex items-center justify-between gap-3">
                <span className="font-semibold flex items-center gap-1.5">
                  <Scissors className="w-3.5 h-3.5 text-rose-300" />
                  Failure Simulation {hasSimActive ? 'Active' : '(click/right-click any node or cable)'}
                </span>
                {hasSimActive && (
                  <button
                    type="button"
                    onClick={() => {
                      setSimDownNodes(new Set());
                      setSimDownCables(new Set());
                    }}
                    className="px-1.5 py-0.5 rounded bg-rose-800/80 hover:bg-rose-700 text-[10px] text-white"
                  >
                    Restore All
                  </button>
                )}
              </div>
              {hasSimActive && (
                <div className="text-[10px] text-rose-200 flex flex-wrap gap-x-3 gap-y-0.5">
                  <span>{simResult.impactedNodes.size} isolated</span>
                  <span>{simResult.impactedK3sServices.length} k3s impacted</span>
                  <span className="text-cyan-300">{simResult.haProtectedNodes.size} HA-protected</span>
                  {simResult.impactedDcs.length > 0 && (
                    <span>DCs: {simResult.impactedDcs.join(', ')}</span>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Compact Health & Flow Legend Overlay */}
          <div className="absolute bottom-3 left-3 z-10 px-3 py-1.5 rounded-lg bg-slate-900/95 border border-slate-800 text-[11px] flex flex-wrap items-center gap-3 pointer-events-none">
            {edgeColorMode === 'heatmap' ? (
              <span className="flex items-center gap-1.5 font-mono text-[10px] text-slate-300">
                <span>Util:</span>
                <span className="w-2.5 h-2 rounded-sm bg-sky-400" title="<10%" />
                <span className="w-2.5 h-2 rounded-sm bg-emerald-500" title="10-35%" />
                <span className="w-2.5 h-2 rounded-sm bg-amber-500" title="35-65%" />
                <span className="w-2.5 h-2 rounded-sm bg-orange-500" title="65-85%" />
                <span className="w-2.5 h-2 rounded-sm bg-rose-500" title=">=85%" />
                <span>0% → 100%</span>
              </span>
            ) : edgeColorMode === 'protocol' ? (
              <span className="flex items-center gap-2 font-mono text-[10px]">
                {(['https', 'vpn', 'k3s', 'dns', 'ha'] as const).map((cls) => (
                  <span key={cls} className="flex items-center gap-1 text-slate-300">
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: TRAFFIC_CLASS_STYLE[cls].color }} />
                    {TRAFFIC_CLASS_STYLE[cls].label}
                  </span>
                ))}
              </span>
            ) : (
              <>
                <span className="flex items-center gap-1.5 text-emerald-300">
                  <span className="w-2 h-2 rounded-full bg-emerald-400" />
                  Verified Up
                </span>
                <span className="flex items-center gap-1.5 text-amber-300">
                  <span className="w-2 h-2 rounded-full bg-amber-400" />
                  Planned / Unverified
                </span>
                <span className="flex items-center gap-1.5 text-rose-300">
                  <span className="w-2 h-2 rounded-full bg-rose-500" />
                  Faulty / Down
                </span>
              </>
            )}
            <span className="h-3 w-px bg-slate-700" />
            <span className="font-mono text-[10px] text-slate-300">
              LOD: <strong className="text-sky-300 capitalize">{effectiveLodTier}</strong>
              {lodMode === 'auto' ? ' (auto)' : ' (pinned)'}
            </span>
            <span className="font-mono text-[10px] text-emerald-300">
              ⚡ {activeTrafficLinkCount} active flow{activeTrafficLinkCount === 1 ? '' : 's'}
            </span>
          </div>
          <style>{`
            @keyframes axonwallDashFlow {
              from { stroke-dashoffset: 40; }
              to { stroke-dashoffset: 0; }
            }
            .axonwall-edge-flow {
              animation-name: axonwallDashFlow;
              animation-timing-function: linear;
              animation-iteration-count: infinite;
            }
          `}</style>
        </div>

        {/* Context Right Drawer */}
        {rightPanel === 'inspector' && (
          <InspectorDrawer
            selectedNode={selectedNode}
            selectedPortId={selectedPortId}
            selectedEdge={selectedEdge}
            nodes={hydrated.nodes}
            health={health}
            fabric={fabric}
            nicHistory={nicHistory}
            simDownNodes={simDownNodes}
            simDownCables={simDownCables}
            onToggleSimNode={toggleSimNode}
            onToggleSimCable={toggleSimCable}
            draftState={draftState}
            onUpdateNode={handleUpdateNode}
            onDeleteNode={handleDeleteNode}
            onUpdateEdge={handleUpdateEdge}
            onDeleteEdge={handleDeleteEdge}
            onStageLocalState={stageLocalState}
            onStageK3sEdit={(edit) =>
              setK3sEdits((prev) => upsertById(prev, edit))
            }
            onStagePeerEdit={(edit) =>
              setPeerEdits((prev) => [
                ...prev.filter((p) => p.peerId !== edit.peerId),
                edit,
              ])
            }
            onClose={() => setRightPanel('none')}
          />
        )}

        {rightPanel === 'diagnostics' && (
          <DiagnosticsDrawer
            open
            onClose={() => setRightPanel('none')}
            diagnostics={diagnostics}
            onFocusTarget={handleFocusTarget}
            onApplyQuickFix={handleQuickFix}
          />
        )}

        {rightPanel === 'cutsheet' && (
          <CableCutSheetDrawer
            open
            onClose={() => setRightPanel('none')}
            nodes={hydrated.nodes}
            cables={hydrated.cables}
            health={health}
          />
        )}

        {rightPanel === 'tracer' && (
          <PathTracerDrawer
            open
            onClose={() => setRightPanel('none')}
            nodes={hydrated.nodes}
            cables={hydrated.cables}
            health={health}
            draftState={draftState}
            fabric={fabric}
            sourceNodeId={traceEndpoints.src}
            targetNodeId={traceEndpoints.dst}
            onChangeEndpoints={(src, dst) => setTraceEndpoints({ src, dst })}
            onHighlightPath={(nodeIds, cableIds) =>
              setTracedHighlight({ nodes: new Set(nodeIds), cables: new Set(cableIds) })
            }
          />
        )}
      </div>

      {/* Modals */}
      <StagedDiffModal
        open={stagedModalOpen}
        onClose={() => setStagedModalOpen(false)}
        liveState={liveState}
        draftState={draftState}
        k3sEdits={k3sEdits}
        peerEdits={peerEdits}
        onRemoveK3sEdit={(id) => setK3sEdits((prev) => prev.filter((k) => k.id !== id))}
        onRemovePeerEdit={(peerId) => setPeerEdits((prev) => prev.filter((p) => p.peerId !== peerId))}
        onResetDraft={() => {
          setDraftState(liveState ? structuredClone(liveState) : null);
          setK3sEdits([]);
          setPeerEdits([]);
        }}
        onApplyComplete={(appliedLocal) => {
          setK3sEdits([]);
          setPeerEdits([]);
          if (appliedLocal && draftState) {
            setLiveState(structuredClone(draftState));
          }
          setBanner({ kind: 'ok', text: 'Phased fabric apply succeeded.' });
          void refreshFingerprint();
          if (typeof window !== 'undefined') {
            window.dispatchEvent(new Event('axonwall:status-refresh'));
          }
          void probeNow();
        }}
      />

      <MultiDcNetBoxModal
        open={multiDcModalOpen}
        onClose={() => setMultiDcModalOpen(false)}
        draftState={draftState}
        nodes={hydrated.nodes}
        cables={hydrated.cables}
        fabric={fabric}
        onStageLocalState={(updater) => setDraftState((prev) => (prev ? updater(prev) : prev))}
        onApplyStitched={({ nodes: nextNodes, cables: nextCables, interDcLinks, summaries }) => {
          commitGraphToDraft(nextNodes, nextCables, true);
          setDraftState((prev) => {
            if (!prev) return prev;
            const cur = TopologyConfigSchema.parse(prev.topology ?? {});
            return {
              ...prev,
              topology: {
                ...cur,
                interDcLinks,
                nodes: nextNodes,
                cables: nextCables,
              },
            };
          });
          setDcFilter('all');
          setBanner({
            kind: 'ok',
            text: `Stitched ${summaries.length} DC(s) with ${interDcLinks.length} inter-DC link(s).`,
          });
          setTimeout(() => void fitView({ padding: 0.14, duration: 300 }), 80);
        }}
        onAddManualInterDcLink={(link) => {
          const srcNode = hydrated.nodes.find(
            (n) => n.netboxSourceId === link.sourceDcId && ((n.hostRef || '').toLowerCase() === link.sourceDevice.toLowerCase() || n.label.toLowerCase() === link.sourceDevice.toLowerCase()),
          );
          const dstNode = hydrated.nodes.find(
            (n) => n.netboxSourceId === link.targetDcId && ((n.hostRef || '').toLowerCase() === link.targetDevice.toLowerCase() || n.label.toLowerCase() === link.targetDevice.toLowerCase()),
          );
          if (srcNode && dstNode) {
            const newEdge: TopologyCableEdge = {
              id: `interdc-${link.id}`,
              sourceNodeId: srcNode.id,
              sourcePortId: link.sourceInterface,
              targetNodeId: dstNode.id,
              targetPortId: link.targetInterface,
              layer: link.medium === 'wireguard' || link.medium === 'ipsec' || link.medium === 'headscale' ? 'vpn' : 'l2-l3',
              medium: link.medium,
              status: link.status,
              cableLabel: link.name,
              color: '#f59e0b',
              vlanIds: [],
              interDc: true,
              sourceDcId: link.sourceDcId,
              targetDcId: link.targetDcId,
            };
            commitGraphToDraft(savedNodes, upsertById(savedCables, newEdge), true);
          }
          setDraftState((prev) => {
            if (!prev) return prev;
            const cur = TopologyConfigSchema.parse(prev.topology ?? {});
            return {
              ...prev,
              topology: {
                ...cur,
                interDcLinks: [...cur.interDcLinks, link],
              },
            };
          });
        }}
      />

      <TriadSyncModal
        open={triadModalOpen}
        onClose={() => setTriadModalOpen(false)}
        nodes={hydrated.nodes}
        cables={hydrated.cables}
        health={health}
        fabric={fabric}
        onFabricRefresh={() => void probeNow()}
        onPullMerged={({ nodes: pulledN, cables: pulledC }) => {
          let nextN = savedNodes;
          for (const n of pulledN ?? []) nextN = upsertById(nextN, n);
          let nextC = savedCables;
          for (const c of pulledC ?? []) nextC = upsertById(nextC, c);
          commitGraphToDraft(nextN, nextC, true);
          setBanner({ kind: 'ok', text: 'Merged NetBox inventory into Topology Studio canvas.' });
        }}
      />

      <CommandPaletteModal
        open={paletteModalOpen}
        onClose={() => setPaletteModalOpen(false)}
        nodes={hydrated.nodes}
        onSelectNode={(nid) => handleFocusTarget(nid)}
        onInsertCatalogNode={handleInsertCatalogNode}
      />

      <ScenarioManagerModal
        open={scenarioModalOpen}
        onClose={() => setScenarioModalOpen(false)}
        draftState={draftState}
        liveNodes={draftState?.topology?.nodes ?? []}
        liveCables={draftState?.topology?.cables ?? []}
        activeScenarioId={activeScenarioId}
        onSelectScenario={(sid) => {
          setActiveScenarioId(sid);
          history.clearHistory();
        }}
        onCreateScenario={(name, description, cloneCurrent) => {
          const now = new Date().toISOString();
          const newId = `scenario-${Date.now().toString(36)}`;
          const newSc = {
            id: newId,
            name,
            description,
            createdAt: now,
            updatedAt: now,
            nodes: cloneCurrent ? structuredClone(hydrated.nodes) : [],
            cables: cloneCurrent ? structuredClone(hydrated.cables) : [],
          };
          setDraftState((prev) => {
            if (!prev) return prev;
            const cur = TopologyConfigSchema.parse(prev.topology ?? {});
            return {
              ...prev,
              topology: {
                ...cur,
                scenarios: [...cur.scenarios, newSc],
              },
            };
          });
          setActiveScenarioId(newId);
        }}
        onDeleteScenario={(sid) => {
          if (activeScenarioId === sid) setActiveScenarioId(undefined);
          setDraftState((prev) => {
            if (!prev) return prev;
            const cur = TopologyConfigSchema.parse(prev.topology ?? {});
            return {
              ...prev,
              topology: {
                ...cur,
                scenarios: cur.scenarios.filter((sc) => sc.id !== sid),
              },
            };
          });
        }}
        onPromoteScenarioToLive={(sid) => {
          const sc = draftState?.topology?.scenarios?.find((s) => s.id === sid);
          if (!sc) return;
          setDraftState((prev) => {
            if (!prev) return prev;
            const cur = TopologyConfigSchema.parse(prev.topology ?? {});
            return {
              ...prev,
              topology: {
                ...cur,
                nodes: structuredClone(sc.nodes),
                cables: structuredClone(sc.cables),
              },
            };
          });
          setActiveScenarioId(undefined);
          setBanner({ kind: 'ok', text: `Promoted scenario "${sc.name}" into Live Fabric draft.` });
        }}
      />

      <FabricSettingsModal
        open={settingsModalOpen}
        onClose={() => setSettingsModalOpen(false)}
        draftState={draftState}
        onStageLocalState={stageLocalState}
      />
    </div>
  );
}

export function TopologyStudioWorkspace({ focusQuery }: { focusQuery?: string }) {
  return (
    <ReactFlowProvider>
      <TopologyStudioCanvas focusQuery={focusQuery} />
    </ReactFlowProvider>
  );
}
